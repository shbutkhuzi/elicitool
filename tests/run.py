import subprocess
import socket
import time
import struct
import sys
from threading import Event, Thread
import re
import os
from socket import timeout as SocketTimeout

from scapy.layers.dot11 import Dot11, Dot11QoS, RadioTap, Dot11CCMP #, Dot11Action
from scapy.layers.dot11 import RadioTap, RadioTapExtendedPresenceMask
from scapy.packet import Raw
from scapy.all import AsyncSniffer, sniff
from scapy.arch.linux import L2ListenSocket

sys.setswitchinterval(0.0005)
# os.sched_setscheduler(0, os.SCHED_FIFO, os.sched_param(50))

AP_INTERFACE = "wlan0"
MONITOR_INTERFACE = "mon0"

FRAME_TYPES = {
    "null": (2, 4),
    "bar": (1, 8),
    "rts": (1, 11),
    "qos-null": (2, 12),
    "qos-data": (2, 8),
    "data": (2, 0),
    "cts": (1, 12),
    "ack": (1, 13),
    "act": (0, 13),
}



class BaseTest:

    def __init__(self, frame_type, count, interval, src=None, dst=None, wakeup_before_run=True):

        self.frame_type = frame_type.lower()
        self.count = count
        self.interval = interval

        self.wakeup_before_run = wakeup_before_run
        self.wakeup_flag = False

        self.injected_cnt = 0
        self.sniff_tx_cnt = 0
        self.end_sniff_event = Event()

        self.send_event = Event()




        self.prn_packets=0




        self.get_ap_mac()
        self.get_associated_client_macs()
        if not self.clients:
            raise RuntimeError("No associated Clients")

        if src == None:
            self.src = self.ap_mac
        else:
            self.src = src.lower()

        if dst == None and len(self.clients) > 1:
            raise RuntimeError(f"Client MAC address is missing. Choose: {self.clients}")
        elif dst == None:
            self.dst = self.clients[0]
        else:
            self.dst = dst.lower()

        self.get_client_ipv4()
        self.__build_frame()
        self.build_bpf_filter()

    def get_ap_mac(self):
        status = subprocess.check_output(
            ["sudo", "-n", "/usr/sbin/hostapd_cli", "-i", AP_INTERFACE, "status"],
            text=True,
        )

        self.ap_mac = next(
            line.split("=", 1)[1]
            for line in status.splitlines()
            if line.startswith("bssid[0]=")
        )
        self.ap_mac = self.ap_mac.lower()

    def get_associated_client_macs(self) -> list[str]:
        output = subprocess.check_output(
            ["sudo", "-n", "/usr/sbin/hostapd_cli", "-i", AP_INTERFACE, "all_sta"],
            text=True,
        )

        self.clients = []
        mac = None

        for line in output.splitlines():
            line = line.strip()
            if re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", line):
                mac = line.lower()
            elif mac is not None and line.startswith("flags="):
                if "[ASSOC]" in line:
                    self.clients.append(mac)
                mac = None

    def get_client_ipv4(self, lease_file="/run/wlan0-ap/dnsmasq.leases"):
        sta_mac = self.dst.lower()
        now = time.time()

        with open(lease_file, encoding="utf-8", errors="replace") as leases:
            for line in leases:
                fields = line.split()
                if len(fields) < 3:
                    continue

                expires, mac, ipv4 = fields[:3]
                if mac.lower() == sta_mac and (expires == "0" or int(expires) > now):
                    self.dst_ipv4 = ipv4
                    return

        raise RuntimeError("Could not get client IPv4 address")

    def __build_frame(self):
        if self.frame_type not in FRAME_TYPES:
            raise ValueError(f"Frame type `{self.frame_type}` not recognized. Available options: {[*FRAME_TYPES]}")

        self.build_frame()
        self.build_frame_bytes()

    def build_frame(self):
        pass

    def build_bpf_filter(self):
        self.bpf_filter  = f" wlan addr2 {self.ap_mac} or wlan addr1 {self.ap_mac}"
        self.bpf_filter += f" or wlan addr2 {self.src} or wlan addr1 {self.src}"
        self.bpf_filter += f" or wlan addr2 {self.dst} or wlan addr1 {self.dst}"

    def build_frame_bytes(self):
        self.frame_bytes = bytearray(bytes(self.frame))
        self.sc_offset = 22

        if isinstance(self.frame, RadioTap):
            self.sc_offset += struct.unpack_from("<H", self.frame_bytes, 2)[0]

    def next_frame(self, seq_num):
        struct.pack_into("<H", self.frame_bytes, self.sc_offset, seq_num << 4)

    def init_criteria(self):
        pass

    def check_criteria(self):
        pass

    def run(self):

        self.init_criteria()

        self.injected_cnt = 0
        self.sniff_tx_cnt = 0

        try:
            self.start_sniff()

            with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003)) as sock:
                sock.bind((MONITOR_INTERFACE, 0))
                
                if self.wakeup_before_run:
                    self.wakeup_flag = False
                    w_sock = L2ListenSocket(iface=MONITOR_INTERFACE, filter=f"wlan addr2 {self.dst}")
                    w_sock.ins.settimeout(5.0)
                    self.launch_wakeup_trigger()
                    w_sock.recv_raw()
                    self.wakeup_flag = True
                
                self.next_frame(0)
                for sequence in range(self.count):

                    if sequence and self.interval and (sequence + 1 < self.count):
                        spin_ns = 1_000_000
                        remaining_ns = deadline_ns - time.perf_counter_ns()
                        if remaining_ns > spin_ns:
                            self.send_event.wait((remaining_ns - spin_ns) / 1_000_000_000)

                        while time.perf_counter_ns() < deadline_ns:
                            pass

                    if sock.send(self.frame_bytes) != len(self.frame_bytes):
                        raise RuntimeError("short packet write")

                    deadline_ns = time.perf_counter_ns() + self.interval * 1_000_000_000

                    self.injected_cnt += 1
                    self.next_frame(sequence+1)

            self.end_sniff_event.clear()
            self.launch_end_sniffer()
            self.end_sniff_event.wait(timeout=10)
            self.end_sniff_event.set()

            self.evaluate()

        except SocketTimeout:
            self.wakeup_flag = True
            print("Fail reason probably is that wake up was not detected.")
            raise
        finally:
            if self.wakeup_before_run:
                w_sock.close()


    def launch_end_sniffer(self):
        def wait_for_injection_end():
            while (not self.end_sniff_event.is_set()) :#and (self.injected_cnt != self.sniff_tx_cnt):
                time.sleep(0.050)

            time.sleep(0.020)  # wait little bit before ending sniff
            print(f"calling end sniff")
            self.end_sniff()
            self.end_sniff_event.set()

        wait_t = Thread(target=wait_for_injection_end)
        wait_t.start()

    def evaluate(self):
        result = self.check_criteria()

        use_color = sys.stdout.isatty()
        pass_label = "\x1b[32mPASS\x1b[0m" if use_color else "PASS"
        fail_label = "\x1b[31mFAIL\x1b[0m" if use_color else "FAIL"
        if result:
            print(pass_label)
        else:
            print(fail_label)


    def start_sniff(self):
        self.snifer_sock = L2ListenSocket(iface=MONITOR_INTERFACE, filter=self.bpf_filter)

        requested = 8 * 1024 * 1024  # 4 MiB
        before = self.snifer_sock.ins.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        self.snifer_sock.ins.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, requested)
        after = self.snifer_sock.ins.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)

        print(f"Receive buffer: {before:,} → {after:,} bytes")

        self.sniffer = AsyncSniffer(opened_socket={self.snifer_sock: MONITOR_INTERFACE},
                                    iface=MONITOR_INTERFACE,
                                    prn=self._sniff_callback,
                                    store=True,
                                    filter=self.bpf_filter,
                                    lfilter=self.pkt_filter)

        self.sniffer.start()

    def end_sniff(self):
        # self.sniffer.stop()

        packets = self.sniffer.stop()
        SOL_PACKET = 263
        PACKET_STATISTICS = 6
        stats = self.snifer_sock.ins.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
        _, drops = struct.unpack("=II", stats)

        print(f"stored={len(packets)}, prn={self.prn_packets}, socket_drops={drops}")
        self.snifer_sock.close()

    def _sniff_callback(self, pkt):
        self.prn_packets += 1

        t1 = time.perf_counter_ns()
        self.sniff_callback(pkt)
        t2 = time.perf_counter_ns()
        # print(f"prn - pkt_type: {pkt[Dot11].type}, subtype: {pkt[Dot11].subtype} prn_packets: {self.prn_packets}, injected_cnt: {self.injected_cnt}, sniff_tx_cnt: {self.sniff_tx_cnt}, end_sniff_event: {self.end_sniff_event.is_set()}, callback_time: {(t2-t1)/1000} us")

        if pkt.haslayer(RadioTap) and "VendorNS" in pkt[RadioTap].present:
            rt = pkt[RadioTap]
            raw_vendor = rt.notdecoded
            # print(f"raw_vendor: {raw_vendor}")
            if "TXFlags" in rt.present and raw_vendor[:3] == b'NEX':
                self.sniff_tx_cnt += 1

    def launch_wakeup_trigger(self):
        
        def send_pings():
            with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as sock:
                for seq in range(10):
                    packet = self.get_ping_packet(seq)
                    sock.sendto(packet, (self.dst_ipv4, 0))
                    time.sleep(0.5)
                    if self.wakeup_flag:
                        break

        ping_t = Thread(target=send_pings)
        ping_t.start()

    def get_ping_packet(self, seq_num: int = 1) -> bytes:

        def checksum(data: bytes) -> int:
            if len(data) % 2:
                data += b"\x00"
            total = sum(struct.unpack(f"!{len(data) // 2}H", data))
            total = (total >> 16) + (total & 0xFFFF)
            total += total >> 16
            return ~total & 0xFFFF

        packet_id = os.getpid() & 0xFFFF
        payload = b"timing-test"
        header = struct.pack("!BBHHH", 8, 0, 0, packet_id, seq_num)
        pkt_checksum = checksum(header + payload)
        return struct.pack("!BBHHH", 8, 0, pkt_checksum, packet_id, seq_num) + payload

    def sniff_callback(self, pkt):
        pass

    def pkt_filter(self, pkt):
        return True

    def get_radiotap(self, ratespec, seed=None):
        if not 0 <= ratespec <= 0xFFFFFFFF:
            raise ValueError("ratespec must fit in an unsigned 32-bit value")

        vendor_present = 1 << 2
        payload = struct.pack("<I", ratespec)

        if seed is not None:
            if not 1 <= seed <= 127:
                raise ValueError("seed must be in 1..127")
            vendor_present |= 1 << 3
            payload += bytes([seed])

        vendor_header = struct.pack("<3sBH", b"NEX", 0, len(payload))
        padding = bytes((-len(payload)) % 4)

        return RadioTap(
            present="TXFlags+VendorNS+Ext",
            Ext=[RadioTapExtendedPresenceMask(present=vendor_present)],
            TXFlags="NOACK",
            notdecoded=vendor_header + payload + padding,
        )

    def broadcom_ratespec(self, phy_format: str, bandwidth_mhz: int) -> int:
        phy = phy_format.strip().lower()
        if phy == "non-ht":
            phy = "legacy"

        # PHY encoding, rate field, allowed bandwidths in MHz
        settings = {
            "legacy": (0, 12, (20, 40, 80)),    # 12 × 500 kb/s = 6 Mb/s
            "ht":     (1, 0, (20, 40)),         # MCS 0
            "vht":    (2, 0x10, (20, 40, 80)),  # NSS 1, MCS 0
        }
        if phy not in settings:
            raise ValueError("phy_format must be legacy, non-HT, HT, or VHT")

        encoding, rate, allowed_widths = settings[phy]
        if bandwidth_mhz not in allowed_widths:
            raise ValueError(f"{phy} bandwidth must be one of {allowed_widths} MHz")

        bandwidth_code = {20: 1, 40: 2, 80: 3}[bandwidth_mhz]
        return 0xC0000000 | (encoding << 24) | (bandwidth_code << 16) | rate



class WakeUpTest(BaseTest):

    test_frame_types = ["null", "qos-null", "qos-data", "data"]

    def __init__(self, frame_type, count, interval, src=None, dst=None, wakeup_before_run=True):
        super().__init__(frame_type, count, interval, src=src, dst=dst,  wakeup_before_run=wakeup_before_run)

        self.prev_pkt = None

    def build_frame(self):

        if self.frame_type not in self.test_frame_types:
            raise ValueError(f"{self.__class__.__name__} allows only following frame types: {self.test_frame_types}. Was given: {self.frame_type}")

        self.frame = Dot11(type=FRAME_TYPES[self.frame_type][0], 
                            subtype=FRAME_TYPES[self.frame_type][1],
                            FCfield="protected+MD",
                            addr1=self.dst,
                            addr2=self.src,
                            addr3=self.ap_mac,
                            SC=0,
                            )

        if self.frame_type in ("qos-null", "qos-data"):
            self.frame /= Dot11QoS(TID=5)
        if self.frame_type in ("data", "qos-data"):
            self.frame /=  Dot11CCMP(# PN0=0x2E, PN1=0x0B, ext_iv=1, key_id=0,
                                    # PN2=0x00, PN3=0x00, PN4=0x00, PN5=0x00,
                        data="")
        self.frame /= Raw(load="hello-world")

        self.radiotap = self.get_radiotap(self.broadcom_ratespec("legacy", 20))
        self.frame = self.radiotap / self.frame

        # self.next_frame(5)
        # self.frame.show()

    def sniff_callback(self, pkt):
        if self.prev_pkt is not None:
            # check ACK response
            if ((pkt.addr1.lower() == self.src) and (pkt[Dot11].type == 1) and (pkt[Dot11].subtype == 13)) \
                and ((self.prev_pkt[Dot11].type == self.frame[Dot11].type) and 
                    (self.prev_pkt[Dot11].subtype == self.frame[Dot11].subtype) and
                    (self.prev_pkt.addr2.lower() == self.src) and (self.prev_pkt.addr1.lower() == self.dst)) : # and previous packet
                self.ack_cnt += 1

        self.prev_pkt = pkt

    def init_criteria(self):
        self.ack_cnt = 0

    def check_criteria(self):
        print(f"Acknowledgements count: {self.ack_cnt}")
        if self.ack_cnt >= 0.90*self.count:
            return True
        else:
            return False


if __name__ == '__main__':
    test1 = WakeUpTest("null", 1000, 0.01)
    test1.run()
    
    # for _ in range(10):
    #     test1.run()

