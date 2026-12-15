package main

import (
	// "fmt"
	"log"
	"time"
	"net"
	"encoding/binary"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	// "github.com/gopacket/gopacket/pcap"
)


type ElicitFramePhyFormat uint32

const (
	Legacy ElicitFramePhyFormat = iota
	HT
	VHT
)

func (e ElicitFramePhyFormat) IsValid() bool {
	return e >= Legacy && e <= VHT
}

type ElicitFramePhyBW uint32 

const (
	BW_20MHz ElicitFramePhyBW = iota + 1
	BW_40MHz
	BW_80MHz
)

func (e ElicitFramePhyBW) IsValid() bool {
	return e >= BW_20MHz && e <= BW_80MHz
}

type ElicitFrame struct {
	srcMac 					net.HardwareAddr
	dstMac   				net.HardwareAddr
	frameType 				layers.Dot11Type
	injectionInterval		time.Duration
	injectionCount			int
	injectionDuration		time.Duration
	phyFormat  				ElicitFramePhyFormat
	phyRate  				uint32
	phyBW  					ElicitFramePhyBW
	phyScramblingSeed  		uint8
	frameBytes				[]byte
	nextSubmissionDeadline	time.Time
	injectionEnd 			time.Time
}


func NewElicitFrame(srcMac net.HardwareAddr, 
					dstMac net.HardwareAddr, 
					frameType layers.Dot11Type,
					injectionInterval time.Duration, 
					injectionCount int,
					injectionDuration time.Duration,
					phyFormat ElicitFramePhyFormat,
					phyRate uint32,
					phyBW ElicitFramePhyBW,
					phyScramblingSeed uint8,) (*ElicitFrame, error){

	if (injectionCount != 0) && (injectionDuration != 0) {
		log.Fatalf("injectionCount and injectionDuration can not be both non-zero. injectionCount: %v, injectionDuration: %v", injectionCount, injectionDuration)
	} else if (injectionCount == 0) && (injectionDuration == 0) {
		log.Fatalf("injectionCount and injectionDuration can not be both zeros")
	}

	return &ElicitFrame{
		srcMac:				srcMac,
		dstMac:				dstMac,
		frameType:			frameType,
		injectionInterval:  injectionInterval,
		injectionCount: 	injectionCount,
		injectionDuration:  injectionDuration,
		phyFormat:			phyFormat,
		phyRate:			phyRate,
		phyBW:				phyBW,
		phyScramblingSeed:  phyScramblingSeed,
	}, nil
}


func (f *ElicitFrame) build() error {
	buffer := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true}

	dot11 := &layers.Dot11{
        Type:           f.frameType,
        Flags:          layers.Dot11FlagsMD | layers.Dot11FlagsWEP,
        Address1:       f.dstMac,
        Address2:       f.srcMac,
        Address3:       f.srcMac,
        SequenceNumber: 0,
        FragmentNumber: 0,
    }

    var err error

	switch f.frameType {
	case layers.Dot11TypeDataNull:
		err = gopacket.SerializeLayers(
	        buffer, opts, dot11,
	    )
	case layers.Dot11TypeDataQOSData:
		
	case layers.Dot11TypeDataQOSNull:
		err = gopacket.SerializeLayers(
	        buffer, opts, dot11,
	        gopacket.Payload([]byte{0x05, 0x00}),
	    )
	case layers.Dot11TypeData:
		
	default:
		log.Fatalf("Frame type %v not implemented", f.frameType)
	}

	if err != nil {
	    return err
	}

	ratespec := getBroadcomRatespec(f.phyFormat, f.phyRate, f.phyBW)
	radiotap := getRadiotap(ratespec, f.phyScramblingSeed)

	macHeader := buffer.Bytes()

	f.frameBytes = make([]byte, 0, len(radiotap)+len(macHeader))
	f.frameBytes = append(f.frameBytes, radiotap...)
	f.frameBytes = append(f.frameBytes, macHeader...)

	return nil
}


func getBroadcomRatespec(format ElicitFramePhyFormat, rate uint32, bw ElicitFramePhyBW) uint32 {
	
	if !format.IsValid() {
		log.Fatalf("Invalid PHY format: %v", format)
	}

	if !bw.IsValid() {
		log.Fatalf("Invalid BW: %v", bw)
	}

	return 0xC0000000 | (uint32(format) << 24) | (uint32(bw) << 16) | rate
}

func getRadiotap(ratespec uint32, seed uint8) []byte {
    if seed > 127 {
        log.Fatalf("seed must be in 1..127, or 0 to omit it")
    }

    vendorPresent := uint32(1 << 2)
    payloadLen := 4

    if seed != 0 {
        vendorPresent |= 1 << 3
        payloadLen++
    }

    padding := (4 - payloadLen%4) % 4

    rt := make([]byte, 20 + payloadLen + padding)

    // Radiotap fixed header
    rt[0] = 0 // Version
    rt[1] = 0 // Padding
    binary.LittleEndian.PutUint16(rt[2:4], uint16(len(rt)))

    // TXFlags + VendorNS + Ext
    binary.LittleEndian.PutUint32(rt[4:8], 0xC0008000)

    // Extended presence bitmap
    binary.LittleEndian.PutUint32(rt[8:12], vendorPresent)

    // TXFlags = NOACK
    binary.LittleEndian.PutUint16(rt[12:14], 0x0008)

    // Vendor namespace header
    copy(rt[14:17], "NEX")
    rt[17] = 0 // Subnamespace
    binary.LittleEndian.PutUint16(rt[18:20], uint16(payloadLen))

    // Vendor payload
    binary.LittleEndian.PutUint32(rt[20:24], ratespec)

    if seed != 0 {
        rt[24] = seed
    }

    return rt
}
