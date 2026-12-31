package main

import (
	"fmt"
	"net"
	"net/netip"
	"time"
	"bufio"
	"bytes"
	"os"
	"strings"

	"github.com/mdlayher/wifi"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"encoding/binary"
)


func waitUntil(deadline time.Time) {
    spinWindow := 1 * time.Millisecond

    remaining := time.Until(deadline)

    if remaining > spinWindow {
        time.Sleep(remaining - spinWindow)
    }

    for time.Now().Before(deadline) {
        // Busy-wait
    }
}

func getIfaceMac(ifaceStr string) (net.HardwareAddr, error) {
	iface, err := net.InterfaceByName(ifaceStr)
	if err != nil {
		return nil, err
	}
	return iface.HardwareAddr, nil
}


func getConnectedClients(ifaceName string) ([]net.HardwareAddr, error) {
	c, err := wifi.New()
	if err != nil {
		return nil, fmt.Errorf("failed to open nl80211 client: %w", err)
	}
	defer c.Close()

	// Find the matching wireless interface
	ifaces, err := c.Interfaces()
	if err != nil {
		return nil, err
	}

	var target *wifi.Interface
	for _, ifi := range ifaces {
		if ifi.Name == ifaceName {
			target = ifi
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("wireless interface %q not found", ifaceName)
	}

	// Fetch all associated stations (clients) on this AP interface
	stations, err := c.StationInfo(target)
	if err != nil {
		return nil, fmt.Errorf("failed to get station info: %w", err)
	}

	macs := make([]net.HardwareAddr, 0, len(stations))
	for _, st := range stations {
		macs = append(macs, st.HardwareAddr)
	}
	return macs, nil
}

func findIPv4ByMAC(leaseFilePath string, targetMAC net.HardwareAddr) (netip.Addr, error) {
	f, err := os.Open(leaseFilePath)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("open lease file: %w", err)
	}
	defer f.Close()

	now := time.Now().Unix()
	var matchedIP netip.Addr

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		// dnsmasq lease format:
		// <expiry_epoch> <mac> <ip> <hostname> <client_id>
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}

		// Parse and compare MAC address (bytes.Equal avoids upper/lowercase issues)
		leaseMAC, err := net.ParseMAC(fields[1])
		if err != nil || !bytes.Equal(leaseMAC, targetMAC) {
			continue
		}

		// Parse IP and ensure it is IPv4
		ip, err := netip.ParseAddr(fields[2])
		if err != nil || !ip.Is4() {
			continue
		}

		// Check lease expiration (0 means infinite lease in dnsmasq)
		var expiry int64
		if _, err := fmt.Sscan(fields[0], &expiry); err == nil {
			if expiry != 0 && expiry < now {
				continue
			}
		}

		matchedIP = ip
	}

	if err := scanner.Err(); err != nil {
		return netip.Addr{}, fmt.Errorf("read lease file: %w", err)
	}

	if !matchedIP.IsValid() {
		return netip.Addr{}, fmt.Errorf("lease not found")
	}

	return matchedIP, nil
}


func buildNullFrame(src net.HardwareAddr, dst net.HardwareAddr) ([]byte, error) {

    radiotap := &layers.RadioTap{
        Present:        []layers.RadioTapPresent{
        	layers.RadioTapPresentTxFlags,
        },
        RadioTapValues: []layers.RadioTapNamespace{
        	{
        		TxFlags: layers.RadioTapTxFlagsNoACK,
        	},
        },
    }

    dot11 := &layers.Dot11{
        Type:           layers.Dot11TypeDataNull,
        Flags:          layers.Dot11FlagsMD | layers.Dot11FlagsWEP,
        Address1:       dst,
        Address2:       src,
        Address3:       src,
        SequenceNumber: 1,
        FragmentNumber: 0,
    }


    buffer := gopacket.NewSerializeBuffer()

    err := gopacket.SerializeLayers(
        buffer,
        gopacket.SerializeOptions{FixLengths: true},
        radiotap,
        dot11,
    )

    if err != nil {
        return nil, err
    }

    return buffer.Bytes(), nil
}

func decodeNexmonVendor(packet gopacket.Packet) *layers.VendorNamespace {
    data := packet.Data()

    rtLen := int(binary.LittleEndian.Uint16(data[2:4]))
    rt := data[:rtLen]

    offset := bytes.Index(rt[8:], []byte("NEX"))
    if offset == -1 {
        return nil
    }
    offset += 8

    if offset+6 > len(rt) {
        return nil
    }

    skipLen := binary.LittleEndian.Uint16(rt[offset+4 : offset+6])

    end := offset + 6 + int(skipLen)
    if end > len(rt) {
        return nil
    }

    return &layers.VendorNamespace{
        OUI:          rt[offset : offset+3],
        SubNamespace: rt[offset+3],
        SkipLength:   skipLen,
        Contents:     rt[offset+6 : end],
    }
}