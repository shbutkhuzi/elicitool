package main

import (
	"fmt"
	"time"
	"log"
	"net"

	// "github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	// "github.com/gopacket/gopacket/pcap"
)

// func buildNullFrame() ([]byte, error) {
//     ap := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
//     sta := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}

//     radiotap := &layers.RadioTap{
//         Present:        []layers.RadioTapPresent{
//         	layers.RadioTapPresentTxFlags,
//         },
//         RadioTapValues: []layers.RadioTapNamespace{
//         	{
//         		TxFlags: layers.RadioTapTxFlagsNoACK,
//         	},
//         },
//     }

//     dot11 := &layers.Dot11{
//         Type:           layers.Dot11TypeCtrlAck,
//         Flags:          layers.Dot11FlagsMD | layers.Dot11FlagsWEP,
//         Address1:       sta,
//         Address2:       ap,
//         Address3:       ap,
//         SequenceNumber: 1,
//         FragmentNumber: 0,
//     }

//     opts := gopacket.SerializeOptions{FixLengths: true}

// 	// Serialize the 802.11 layer separately
// 	macBuffer := gopacket.NewSerializeBuffer()

// 	if err := gopacket.SerializeLayers(macBuffer, opts, dot11); err != nil {
// 	    log.Fatal(err)
// 	}

// 	// Keep only the actual 10-byte ACK header
// 	macHeader := macBuffer.Bytes()[:10]

// 	// Combine Radiotap with the corrected MAC header
// 	buffer := gopacket.NewSerializeBuffer()

// 	err := gopacket.SerializeLayers(
// 	    buffer,
// 	    opts,
// 	    radiotap,
// 	    gopacket.Payload(macHeader),
// 	)

//     if err != nil {
//         return nil, err
//     }

//     return buffer.Bytes(), nil
// }

func main() {

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	nullframe, err := NewElicitFrame(
		net.HardwareAddr{0xba, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa},
		net.HardwareAddr{0xba, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc},
		layers.Dot11TypeDataNull,
		5 * time.Millisecond,
		20,
		0,
		Legacy,
		12,
		BW_80MHz,
		0,
	)

	if err != nil {
		log.Fatalf("Error while building frame: %v", err)
	}

	fmt.Printf("Null frame: 0x%x\n", nullframe.frameBytes)

	test := NewEliciTest("", 0, 5 * time.Millisecond, 3 * time.Second)
	test.run()

	// etest := EliciTest{}
	// if err := etest.getAPMAC(); err != nil {
	// 	log.Fatalf("error getting ap mac: %v", err)
	// }
	// fmt.Printf("AP mac address: %v\n", etest.apMac);

	// macs, err := getConnectedClients("wlan0")
	// if err != nil {
	// 	log.Fatal(err)
	// }

	// for _, mac := range macs {
	// 	fmt.Println("Connected client MAC:", mac)

	// 	ip, err := FindIPv4ByMAC("/run/wlan0-ap/dnsmasq.leases", mac)
	// 	if err != nil {
	// 		fmt.Println("Lookup failed:", err)
	// 		return
	// 	}

	// 	fmt.Println("Found IPv4:", ip)
	// }

	// const iface = "mon0"

	// handle, err := pcap.OpenLive(iface, 65535, false, pcap.BlockForever)
	// if err != nil {
	// 	log.Fatalf("open %s: %v", iface, err)
	// }
	// defer handle.Close()

	// if err := handle.SetBPFFilter("wlan[4] == 0x02"); err != nil {
	// 	log.Fatalf("Error setting bpf filter: %v", err)
	// }

	// linkType := handle.LinkType()
	// fmt.Printf("Listening on %s (%v)\n", iface, linkType)
	// source := gopacket.NewPacketSource(handle, linkType)



	// txHandle, err := pcap.OpenLive("mon0", 65535, true, pcap.BlockForever)
	// if err != nil {
	//     log.Fatal(err)
	// }
	// defer txHandle.Close()

	// frameBytes, err := buildNullFrame()
	// if err != nil {
	//     log.Fatal(err)
	// }

	// fmt.Printf("Frame: %x\n", frameBytes)
	// fmt.Printf("Length: %d bytes\n", len(frameBytes))

	// if err := txHandle.WritePacketData(frameBytes); err != nil {
	// 	log.Fatalf("error sending a frame: %v", err)
	// }

	// for i := 1; i <= 100; i++ {
	// 	packet, err := source.NextPacket()
	// 	if err != nil {
	// 		log.Fatalf("read frame: %v", err)
	// 	}

	// 	timestamp := packet.Metadata().Timestamp.Format("15:04:05.000000")
	// 	fmt.Printf("%3d  %s  %5d bytes", i, timestamp, len(packet.Data()))
	// 	if frame, ok := packet.Layer(layers.LayerTypeDot11).(*layers.Dot11); ok {
	// 	    fmt.Printf("  %20v  TA: %6v  RA: %6v",
	// 	        frame.Type,
	// 	        frame.Address2,
	// 	        frame.Address1,
	// 	    )
	// 	}
	// 	fmt.Println()
	// }
}
