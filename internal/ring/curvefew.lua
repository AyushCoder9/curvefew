-- Watches TLS record headers to see whether a handshake worked, and says so at once.
-- It passes everything through untouched and cannot see anything that is encrypted.
local Watch = {}
Watch.id = "curvefew"
Watch.__index = Watch

function Watch:new()
  return setmetatable({ up = { skip = 0, head = "" }, down = { skip = 0, head = "" }, steps = 0, result = "refused" }, Watch)
end

function Watch:start_analyze(txn, chn)
  filter.register_data_filter(self, chn)
end

-- Calls each(kind, size, first) for every record, where first is the first byte inside it.
local function records(side, bytes, each)
  local at, len = 1, #bytes
  while at <= len do
    if side.skip > 0 then
      local n = math.min(side.skip, len - at + 1)
      side.skip = side.skip - n
      at = at + n
    else
      side.head = side.head .. bytes:sub(at, at)
      at = at + 1
      if #side.head >= 5 then
        local kind, _, _, high, low, first = side.head:byte(1, 6)
        local size = high * 256 + low
        if first or size == 0 then
          side.head, side.skip = "", math.max(size - 1, 0)
          each(kind, size, first)
        end
      end
    end
  end
end

function Watch:tell(txn, result)
  if self.told then return end
  self.told = true
  txn:set_var("sess.told", "1")
  txn:log(core.info, string.format('{"way":"%s","state":%d,"result":"%s","who":"%s","shape":"%s"}',
    txn:get_var("sess.way") or "", txn:get_var("sess.state") or 0, result, txn:get_var("sess.who") or "", txn:get_var("sess.shape") or ""))
end

function Watch:tcp_payload(txn, chn)
  if chn:input() == 0 or self.told then return end
  local bytes = chn:data()
  if not bytes then return end
  if chn:is_resp() then
    records(self.down, bytes, function(kind)
      if kind == 21 and self.steps == 0 then self:tell(txn, "failed") end
      if kind == 22 then self.answered = true end
    end)
  else
    records(self.up, bytes, function(kind, size, first)
      if not self.answered then
        if kind == 21 then self:tell(txn, "failed") end
      elseif kind == 21 then
        self:tell(txn, "failed")
      elseif kind == 23 then
        -- In TLS 1.3 alerts are encrypted, but their size gives them away.
        if self.steps == 0 and size == 19 then self:tell(txn, "failed") end
        self.steps = self.steps + 1
      elseif kind == 22 and self.steps == 0 and first ~= 1 then -- 1 is a second hello, after a retry
        self.steps = 1
      end
      if self.steps == 2 then self:tell(txn, "worked") end
    end)
  end
end

core.register_filter("curvefew", Watch, function(self) return self end)
