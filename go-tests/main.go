package main

import (
	// "fmt"
	"log"
	"net"
	"time"

	"github.com/gopacket/gopacket/layers"
)

func main() {

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	nullframe, err := NewElicitFrame(
		nil, //net.HardwareAddr{0xba, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa},
		nil, //net.HardwareAddr{0xba, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc},
		layers.Dot11TypeDataNull,
		5*time.Millisecond,
		2,
		0, //15*time.Millisecond,
		Legacy,
		12,
		BW_80MHz,
		0,
	)

	nullframe2, err := NewElicitFrame(
		net.HardwareAddr{0xba, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa},
		nil, //net.HardwareAddr{0xba, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc},
		layers.Dot11TypeDataQOSNull,
		5*time.Millisecond,
		2,
		0, //15*time.Millisecond,
		Legacy,
		12,
		BW_80MHz,
		0,
	)

	if err != nil {
		log.Fatalf("Error while building frame: %v", err)
	}

	// log.Printf("Null frame: 0x%x\n", nullframe.frameBytes)

	test := NewEliciTest(
		[]*ElicitFrame{nullframe, nullframe2},
		2*time.Millisecond,
		true,
		nil,
	)
	test.run()
}
