"""Extract bounded fields. Family hints never confer trust."""

import ipaddress
import json
import re

GROUPS = {
    "industrial": "plc modbus dnp3 scada s7comm opcua enip bacnet iec104",
    "communications": "satellite satcom modem radio voip sip pbx snmp",
    "remote-access": "vpn wireguard openvpn ipsec sslvpn",
    "network": "switch router firewall accesspoint wifi wlan hostapd dhcp ap fortigate",
    "identity": "kerberos ldap winlogon domaincontroller 4624 4625 4768 4771",
    "database": "postgres postgresql mysql mariadb mssql oracle redis mongodb",
    "mail": "exchange postfix smtp imap dovecot",
    "commerce": "checkout payment ecommerce order storefront",
    "web": "apache httpd nginx iis http https",
}
WORDS = {word: group for group, words in GROUPS.items() for word in words.split()}
PAIR = re.compile(
    r'(?:^|\s)([a-zA-Z][\w.-]{0,39})=(?:"([^"\r\n]{0,256})"|([^\s"]{1,256}))'
)


def profile(message):
    if not isinstance(message, str) or not message.strip():
        return {}
    text = message[:8192].strip()
    if text.startswith(("LEEF:1.0|", "LEEF:2.0|")):
        version = text[5]
        header = text.split("|", 5 if version == "1" else 6)
        if len(header) == (6 if version == "1" else 7):
            delimiter = "\t" if version == "1" else header[5]
            if re.fullmatch(r"0[xX][0-9a-fA-F]{2}", delimiter):
                delimiter = chr(int(delimiter, 16))
            if len(delimiter) == 1 and delimiter != "=":
                attributes = {}
                for pair in header[-1].split(delimiter):
                    key, equals, value = pair.partition("=")
                    if equals:
                        attributes.setdefault(key.lower(), value)
                row = profile(json.dumps(attributes))
                row["format"] = "leef"
                return row
    fields = {}
    fmt = "text"
    if text.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                fields = {
                    k.lower(): str(v)[:256]
                    for k, v in obj.items()
                    if type(v) in (str, int)
                }
                fmt = "json"
        except (ValueError, RecursionError):
            pass
    else:
        parts = text.split("|", 7)
        cef = len(parts) == 8 and parts[0].startswith("CEF:")
        for match in PAIR.finditer(parts[-1] if cef else text):
            fields.setdefault(match[1].lower(), match[2] or match[3] or "")
        fmt = "cef" if cef else "key-value" if fields else fmt
    words = re.findall(r"[a-z0-9]+", text[:512].lower())
    result = {
        "format": fmt,
        "family": next((WORDS[w] for w in words if w in WORDS), "custom"),
    }
    for key, names in (
        (
            "src",
            (
                "src",
                "srcip",
                "src_ip",
                "source_ip",
                "client_ip",
                "ipaddress",
                "sourceipaddress",
                "clientip",
                "callerip",
            ),
        ),
        ("dst", ("dst", "dstip", "dst_ip", "destination_ip", "server_ip")),
    ):
        value = next((fields[n] for n in names if n in fields), "")
        try:
            if "%" not in value:
                result[key] = str(ipaddress.ip_address(value))
        except ValueError:
            pass
    for key in (
        "action",
        "act",
        "outcome",
        "status",
        "eventname",
        "operationname",
        "methodname",
    ):
        if re.fullmatch(r"[\w.-]{1,48}", fields.get(key, "")):
            result["action"] = fields[key].lower()
            break
    return result
