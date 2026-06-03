"""TLS analyzer — JA3 fingerprint extraction and matching."""

import hashlib
import struct
from ..models import TLSInfo


# Known-bad JA3 hashes (Cobalt Strike, Metasploit, common malware)
KNOWN_BAD_JA3 = {
    "72a589da586844d7f0818ce684948eea": "Cobalt Strike",
    "a0e9f5d64349fb13191bc781f81f42e1": "Cobalt Strike (4.x)",
    "6734f37431670b3ab4292b8f60f29984": "Trickbot",
    "e7d705a3286e19ea42f587b344ee6865": "Metasploit Meterpreter",
    "4d7a28d6f2263ed61de88ca66eb011e3": "Emotet",
    "51c64c77e60f3980eea90869b68c58a8": "Dridex",
    "36f7277af969a6947a61ae0b815907a1": "IcedID",
    "b62e3e60b07b015c695c5de0b479a85e": "QakBot",
}


class TlsAnalyzer:
    """Extract JA3 fingerprints from TLS Client Hello packets."""

    def analyze(self, tls_packets: list) -> list[TLSInfo]:
        from scapy.all import IP, TCP
        results = []

        for pkt in tls_packets:
            if not pkt.haslayer(TCP):
                continue

            try:
                raw = bytes(pkt[TCP].payload)
                if len(raw) < 6:
                    continue

                # TLS record: content_type=22 (handshake), then version, length
                if raw[0] != 0x16:
                    continue

                # Handshake type 1 = Client Hello
                if raw[5] != 0x01:
                    continue

                ja3_str, sni = self._parse_client_hello(raw[5:])
                if not ja3_str:
                    continue

                ja3_hash = hashlib.md5(ja3_str.encode()).hexdigest()
                is_bad = ja3_hash in KNOWN_BAD_JA3
                label = KNOWN_BAD_JA3.get(ja3_hash, "")

                results.append(TLSInfo(
                    src_ip=pkt[IP].src,
                    dst_ip=pkt[IP].dst,
                    dst_port=pkt[TCP].dport,
                    ja3_hash=ja3_hash,
                    ja3_full=ja3_str,
                    server_name=sni,
                    is_known_bad=is_bad,
                    ja3_label=label,
                ))
            except Exception:
                continue

        return results

    def _parse_client_hello(self, data: bytes) -> tuple:
        """Parse TLS Client Hello to extract JA3 fields."""
        if len(data) < 38:
            return "", ""

        # Skip handshake header (1 type + 3 length)
        pos = 4

        # Client version (2 bytes)
        if pos + 2 > len(data):
            return "", ""
        tls_version = struct.unpack("!H", data[pos:pos+2])[0]
        pos += 2

        # Random (32 bytes)
        pos += 32

        # Session ID
        if pos + 1 > len(data):
            return "", ""
        sid_len = data[pos]
        pos += 1 + sid_len

        # Cipher suites
        if pos + 2 > len(data):
            return "", ""
        cs_len = struct.unpack("!H", data[pos:pos+2])[0]
        pos += 2
        cipher_suites = []
        for i in range(0, cs_len, 2):
            if pos + 2 > len(data):
                break
            cs = struct.unpack("!H", data[pos:pos+2])[0]
            # Skip GREASE values
            if (cs & 0x0f0f) != 0x0a0a:
                cipher_suites.append(str(cs))
            pos += 2

        # Compression methods
        if pos + 1 > len(data):
            return "", ""
        comp_len = data[pos]
        pos += 1 + comp_len

        # Extensions
        extensions = []
        elliptic_curves = []
        ec_point_formats = []
        sni = ""

        if pos + 2 <= len(data):
            ext_total_len = struct.unpack("!H", data[pos:pos+2])[0]
            pos += 2
            ext_end = pos + ext_total_len

            while pos + 4 <= ext_end and pos + 4 <= len(data):
                ext_type = struct.unpack("!H", data[pos:pos+2])[0]
                ext_len = struct.unpack("!H", data[pos+2:pos+4])[0]
                pos += 4

                # Skip GREASE
                if (ext_type & 0x0f0f) != 0x0a0a:
                    extensions.append(str(ext_type))

                ext_data = data[pos:pos+ext_len]

                # SNI (ext_type 0)
                if ext_type == 0 and len(ext_data) > 5:
                    try:
                        name_len = struct.unpack("!H", ext_data[3:5])[0]
                        sni = ext_data[5:5+name_len].decode("ascii", errors="replace")
                    except Exception:
                        pass

                # Supported groups / elliptic curves (ext_type 10)
                if ext_type == 10 and len(ext_data) >= 2:
                    ec_len = struct.unpack("!H", ext_data[0:2])[0]
                    for i in range(2, min(2 + ec_len, len(ext_data)), 2):
                        if i + 2 <= len(ext_data):
                            curve = struct.unpack("!H", ext_data[i:i+2])[0]
                            if (curve & 0x0f0f) != 0x0a0a:
                                elliptic_curves.append(str(curve))

                # EC point formats (ext_type 11)
                if ext_type == 11 and len(ext_data) >= 1:
                    fmt_len = ext_data[0]
                    for i in range(1, min(1 + fmt_len, len(ext_data))):
                        ec_point_formats.append(str(ext_data[i]))

                pos += ext_len

        # Build JA3 string: TLSVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
        ja3_str = ",".join([
            str(tls_version),
            "-".join(cipher_suites),
            "-".join(extensions),
            "-".join(elliptic_curves),
            "-".join(ec_point_formats),
        ])

        return ja3_str, sni
