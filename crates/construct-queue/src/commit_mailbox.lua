#!lua
-- KEYS: committed marker, recent replay marker (or committed key again), partial
-- journal, wake outbox (or committed key again), user stream if enabled, then devices.
-- ARGV: commit TTL, replay TTL (0 for identified), user enabled, maxlen, message
-- id, payload, wakeup, sealed binding, recipient, outbox capacity (0 disables),
-- banner flag, then device presence channels, device IDs and stream fingerprints.
local ttl, recent, user, maxlen = ARGV[1], ARGV[2] ~= '0', ARGV[3] == '1', ARGV[4]
local id, payload, wakeup, binding = ARGV[5], ARGV[6], ARGV[7], ARGV[8]
local first_device = user and 6 or 5
local devices = #KEYS - first_device + 1
if redis.call('EXISTS', KEYS[1], KEYS[2]) ~= 0 then return false end

-- Redis does not roll back earlier commands when one fails. Detect a broken
-- journal or missing permission to record success before appending anything.
if not redis.acl_check_cmd('SETEX', KEYS[1], ttl, '1')
    or (recent and not redis.acl_check_cmd('SETEX', KEYS[2], ARGV[2], '1'))
    or not redis.acl_check_cmd('DEL', KEYS[3])
    or not redis.acl_check_cmd('HSET', KEYS[3], 'acl-probe', '1')
    or not redis.acl_check_cmd('EXPIRE', KEYS[3], ttl, 'NX') then
  return redis.error_reply('NOPERM cannot record mailbox commit or partial success')
end
local recorded = {}
local journal = redis.call('HGETALL', KEYS[3])
for i = 1, #journal, 2 do recorded[journal[i]] = journal[i + 1] end

if recorded.id then
  if recorded.binding ~= binding then
    return redis.error_reply('ERR sealed partial send does not match earlier ciphertext and recipient')
  end
  -- The serialized envelope and the stream field must name the same ID. Ask
  -- Rust to serialize under the first server-generated ID; change nothing yet.
  if recorded.id ~= id then return recorded.id end
end

-- A nested RESP error aborts the Rust Redis call, losing the other slot results.
-- Carry command refusals as data (a one-element array) rather than RESP errors.
local function outcome(reply)
  if type(reply) == 'table' and reply.err then return {reply.err} end
  return reply
end

local slots, added = {}, {}
local device_landed = false
for i = 5, #KEYS do
  local hash = ARGV[7 + 2 * devices + i]
  if recorded[hash] then
    slots[#slots + 1] = 1 -- Landed on a previous call.
  else
    local reply = redis.pcall('XADD', KEYS[i], 'MAXLEN', '~', maxlen, '*',
        'message_id', id, 'payload', payload)
    slots[#slots + 1] = outcome(reply)
    if type(reply) == 'string' then
      added[#added + 1] = hash
      recorded[hash] = '1'
    end
  end
  if i >= first_device and type(slots[#slots]) ~= 'table' then device_landed = true end
end

local accepted = (user and type(slots[1]) ~= 'table') or (not user and device_landed)
if accepted then
  redis.call('SETEX', KEYS[1], ttl, '1')
  if recent then redis.call('SETEX', KEYS[2], ARGV[2], '1') end
  redis.call('DEL', KEYS[3])
elseif #added > 0 then
  if recent and not recorded.id then redis.call('HSET', KEYS[3], 'id', id, 'binding', binding) end
  for _, hash in ipairs(added) do redis.call('HSET', KEYS[3], hash, '1') end
  redis.call('EXPIRE', KEYS[3], ttl, 'NX')
end

local presence = redis.pcall('PUBSUB', 'NUMSUB', wakeup, unpack(ARGV, 12, 11 + devices))
slots[#slots + 1] = outcome(presence)
if #added > 0 then redis.pcall('PUBLISH', wakeup, '1') end

local capacity = tonumber(ARGV[10])
if accepted and capacity > 0 then
  local offline = {}
  for n = 1, devices do
    local slot = (user and 1 or 0) + n
    if type(slots[slot]) ~= 'table' and (presence[n * 2 + 2] or 0) == 0 then
      offline[#offline + 1] = ARGV[11 + devices + n]
    end
  end
  local unaddressed = (presence[2] or 0) == 0
  if unaddressed or #offline > 0 then
    local depth = redis.pcall('XLEN', KEYS[4])
    if type(depth) == 'number' and depth >= capacity then
      slots[#slots + 1] = {'wake outbox at capacity'}
    elseif type(depth) ~= 'number' then
      slots[#slots + 1] = outcome(depth)
    else
      -- No sender, tag, message ID, token or payload in the wake job. Do not trim
      -- unacknowledged jobs to make room: fall back to the existing wake on a reply.
      slots[#slots + 1] = outcome(redis.pcall('XADD', KEYS[4], '*',
          'recipient', ARGV[9], 'devices', cmsgpack.pack(offline),
          'legacy', unaddressed and '1' or '0', 'announce', ARGV[11]))
    end
  end
end
return slots
