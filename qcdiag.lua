local qcdiag = Proto("qcdiag", "Qualcomm DIAG Log Record")

local f_cmd      = ProtoField.uint8("qcdiag.cmd", "Command", base.HEX)
local f_len1     = ProtoField.uint16("qcdiag.len", "Outer Length", base.DEC)
local f_len2     = ProtoField.uint16("qcdiag.inner_len", "Inner Length", base.DEC)
local f_logcode  = ProtoField.uint16("qcdiag.logcode", "Log Code", base.HEX)
local f_ts       = ProtoField.uint64("qcdiag.ts", "Modem Timestamp", base.HEX)
local f_payload  = ProtoField.bytes("qcdiag.payload", "Payload")

qcdiag.fields = { f_cmd, f_len1, f_len2, f_logcode, f_ts, f_payload }

local log_names = {
    [0x1568] = "IMS RTP Packet",
    [0x1569] = "IMS SIP Message",
    [0x156A] = "IMS RTP/RTCP Stats",
    [0x1830] = "Vocoder Frame (0x1830)",
    [0x1831] = "Vocoder Frame (0x1831)",
    [0x1832] = "Vocoder Frame (0x1832)",
    [0xB0C0] = "LTE RRC OTA",
    [0xB0C1] = "LTE RRC MIB",
    [0xB0C2] = "LTE RRC Serving Cell Info",
    [0xB0E0] = "LTE ESM Plain OTA Incoming",
    [0xB0E1] = "LTE ESM Plain OTA Outgoing",
    [0xB0E2] = "LTE ESM OTA Incoming",
    [0xB0E3] = "LTE ESM OTA Outgoing",
    [0xB0EA] = "LTE EMM Plain OTA Incoming",
    [0xB0EB] = "LTE EMM Plain OTA Outgoing",
    [0xB0EC] = "LTE EMM OTA Incoming",
    [0xB0ED] = "LTE EMM OTA Outgoing",
}

local sip_dissector = Dissector.get("sip")
local nas_dissector = Dissector.get("nas-eps")
local data_dissector = Dissector.get("data")

local rrc_channels = {
    [0x01] = Dissector.get("lte-rrc.bcch.bch"),
    [0x02] = Dissector.get("lte-rrc.bcch.dl.sch"),
    [0x03] = Dissector.get("lte-rrc.mcch"),
    [0x04] = Dissector.get("lte-rrc.pcch"),
    [0x05] = Dissector.get("lte-rrc.dl.ccch"),
    [0x06] = Dissector.get("lte-rrc.dl.dcch"),
    [0x07] = Dissector.get("lte-rrc.ul.ccch"),
    [0x08] = Dissector.get("lte-rrc.ul.dcch"),
}

function qcdiag.dissector(buffer, pinfo, tree)
    local len = buffer:len()
    if len < 16 then return end

    pinfo.cols.protocol = "QCDIAG"
    local logcode = buffer(6, 2):le_uint()
    local label = log_names[logcode] or string.format("Log 0x%04X", logcode)
    pinfo.cols.info = label

    local subtree = tree:add(qcdiag, buffer(), string.format("Qualcomm DIAG (%s)", label))
    subtree:add(f_cmd, buffer(0, 1))
    subtree:add_le(f_len1, buffer(2, 2))
    subtree:add_le(f_len2, buffer(4, 2))
    subtree:add_le(f_logcode, buffer(6, 2)):append_text(" (" .. label .. ")")
    subtree:add_le(f_ts, buffer(8, 8))

    local payload_tvb = buffer(16):tvb()
    local plen = payload_tvb:len()
    subtree:add(f_payload, buffer(16))

    -- 1. IMS SIP (0x1569)
    if logcode == 0x1569 then
        local raw = payload_tvb():raw()
        local sip_offset = raw:find("INVITE ") or raw:find("SIP/2.0") or raw:find("BYE ") or raw:find("ACK ") or raw:find("REGISTER ") or raw:find("OPTIONS ") or raw:find("CANCEL ") or raw:find("PRACK ") or raw:find("UPDATE ")
        if sip_offset then
            sip_dissector:call(payload_tvb(sip_offset - 1):tvb(), pinfo, tree)
            return
        end
    end

    -- 2. LTE NAS Plain/OTA (0xB0E0-0xB0E3, 0xB0EA-0xB0ED)
    if (logcode >= 0xB0E0 and logcode <= 0xB0E3) or (logcode >= 0xB0EA and logcode <= 0xB0ED) then
        if plen > 4 then
            nas_dissector:call(payload_tvb(4):tvb(), pinfo, tree)
            return
        end
    end

    -- 3. LTE RRC OTA (0xB0C0)
    if logcode == 0xB0C0 and plen > 16 then
        local ver = payload_tvb(0, 1):uint()
        local hdr_len = (ver >= 15) and 17 or ((ver >= 8) and 16 or 13)
        if plen > hdr_len then
            local pdu_num = payload_tvb(hdr_len - 3, 1):uint()
            local rrc_dissector = rrc_channels[pdu_num]
            if rrc_dissector then
                rrc_dissector:call(payload_tvb(hdr_len):tvb(), pinfo, tree)
                return
            end
        end
    end

    data_dissector:call(payload_tvb, pinfo, tree)
end

local wtap_encap = DissectorTable.get("wtap_encap")
wtap_encap:add(wtap.USER0, qcdiag)
