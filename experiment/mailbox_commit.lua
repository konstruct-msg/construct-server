#!lua
-- Redis 7 experiment for task 390; not wired into the production mailbox.
-- The shebang selects modern script flags: refuse once at admission under OOM.
-- KEYS: existing committed marker, optional fast sealed replay marker, partial journal,
--       selected streams (legacy first if enabled).
-- ARGV: commit TTL, fast marker TTL (0 = unused), legacy flag, MAXLEN, message_id,
--       opaque payload, wakeup channel, then one opaque hash per stream.
local ttl = tonumber(ARGV[1])
local fast_ttl = tonumber(ARGV[2])
local legacy = ARGV[3] == '1'
local maxlen = tonumber(ARGV[4])
local function integer(n, low, high)
  return n and n >= low and n <= high and n == math.floor(n)
end
if #KEYS < 3 or #ARGV ~= #KEYS + 4 or not integer(ttl, 1, 604800)
    or not integer(fast_ttl, 0, ttl) or not integer(maxlen, 1, 2147483647)
    or (ARGV[3] ~= '0' and ARGV[3] ~= '1') then
  return redis.error_reply('ERR invalid mailbox commit arguments')
end
if (fast_ttl > 0 and redis.call('EXISTS', KEYS[2]) == 1)
    or redis.call('EXISTS', KEYS[1]) == 1 then
  return {'replay', 0}
end

-- Redis does not roll back earlier writes. Check the commands required to record
-- committed or partial success before executing the first XADD. Wakeup is not a receipt.
if not redis.acl_check_cmd('SETEX', KEYS[1], ttl, '1')
    or (fast_ttl > 0 and not redis.acl_check_cmd('SETEX', KEYS[2], fast_ttl, '1'))
    or not redis.acl_check_cmd('DEL', KEYS[3])
    or not redis.acl_check_cmd('SADD', KEYS[3], 'acl-probe')
    or not redis.acl_check_cmd('EXPIRE', KEYS[3], ttl, 'NX') then
  return redis.error_reply('NOPERM cannot record mailbox commit or partial success')
end

-- A wrong type in our journal must also be detected before appending.
local recorded = {}
for _, hash in ipairs(redis.call('SMEMBERS', KEYS[3])) do recorded[hash] = true end
local added = {}
local user = false
local devices = 0
for i = 4, #KEYS do
  local hash = ARGV[i + 4]
  local landed = recorded[hash] == true
  if not landed then
    local reply = redis.pcall('XADD', KEYS[i], 'MAXLEN', '~', maxlen, '*',
        'message_id', ARGV[5], 'payload', ARGV[6])
    landed = type(reply) == 'string'
    if landed then added[#added + 1] = hash end
  end
  if landed then
    if legacy and i == 4 then user = true else devices = devices + 1 end
  end
end

local accepted = (legacy and user) or (not legacy and devices > 0)
if accepted then
  redis.call('SETEX', KEYS[1], ttl, '1')
  if fast_ttl > 0 then redis.call('SETEX', KEYS[2], fast_ttl, '1') end
  redis.call('DEL', KEYS[3])
elseif #added > 0 then
  for _, hash in ipairs(added) do redis.call('SADD', KEYS[3], hash) end
  -- Retain from the first landed copy, not from the last retry.
  redis.call('EXPIRE', KEYS[3], ttl, 'NX')
end

if #added > 0 then redis.pcall('PUBLISH', ARGV[7], '1') end
return {accepted and 'accepted' or 'retry', #added}
