#!lua
-- KEYS: receipt, recent replay marker (or the receipt again), partial journal, user stream if
-- enabled, then device streams.
-- ARGV: receipt TTL, replay TTL (0 for identified), user enabled, maxlen, message id, payload,
-- wakeup channel, sealed binding, receipt value while a push is owed ('' to owe none), then
-- device presence channels and stream fingerprints.
-- Returns false for a replay, 1 for a replay whose push is still owed, the original message id
-- to resume a partial sealed send under, or the outcome of every write, the presence counts and
-- whether a push is owed.
local ttl, recent, user, maxlen = ARGV[1], ARGV[2] ~= '0', ARGV[3] == '1', ARGV[4]
local id, payload, wakeup, binding, owes_push = ARGV[5], ARGV[6], ARGV[7], ARGV[8], ARGV[9]
local first_device = user and 5 or 4
local devices = #KEYS - first_device + 1
if redis.call('EXISTS', KEYS[1], KEYS[2]) ~= 0 then
  if owes_push ~= '' and redis.pcall('GET', KEYS[1]) == owes_push then return 1 end
  return false
end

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
for i = 4, #KEYS do
  local hash = ARGV[6 + devices + i]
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

-- After the writes, so that a device which connected in time to read them is not pushed.
local presence = redis.pcall('PUBSUB', 'NUMSUB', wakeup, unpack(ARGV, 10, 9 + devices))
local owed = false
if owes_push ~= '' then
  -- Someone may have nothing listening. The caller decides who; a failed read counts as nobody.
  for n = 2, 2 * devices + 2, 2 do owed = owed or (presence[n] or 0) == 0 end
end

local accepted = (user and type(slots[1]) ~= 'table') or (not user and device_landed)
if accepted then
  redis.call('SETEX', KEYS[1], ttl, owed and owes_push or '1')
  if recent then redis.call('SETEX', KEYS[2], ARGV[2], '1') end
  redis.call('DEL', KEYS[3])
elseif #added > 0 then
  if recent and not recorded.id then redis.call('HSET', KEYS[3], 'id', id, 'binding', binding) end
  for _, hash in ipairs(added) do redis.call('HSET', KEYS[3], hash, '1') end
  redis.call('EXPIRE', KEYS[3], ttl, 'NX')
end
if #added > 0 then redis.pcall('PUBLISH', wakeup, '1') end

slots[#slots + 1] = outcome(presence)
slots[#slots + 1] = owed and 1 or 0
return slots
