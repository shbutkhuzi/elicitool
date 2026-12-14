package main

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"time"
	"bytes"
	"os"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)


type EliciTest struct{
	src    			net.HardwareAddr
	dst  			net.HardwareAddr
	dstIPv4			netip.Addr
	frameCount		int
	frameInterval	time.Duration
	duration		time.Duration
	apMac			net.HardwareAddr
	pingWakeup 		bool
}

type ElicitState int

const (
	RxHandlerReady ElicitState = iota
	StaAwake
)

func (e EliciTest) sender(ch chan ElicitState) {

	txHandle, err := pcap.OpenLive(ifaceMon, 65535, true, pcap.BlockForever)
	if err != nil {
	    log.Fatal(err)
	}
	defer txHandle.Close()

	frameBytes, err := buildNullFrame(e.src, e.dst)
	if err != nil {
	    log.Fatal(err)
	}

	if e.pingWakeup {

		icmpConn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
		if err != nil {
			log.Fatalf("listen icmp: %v", err)
		}
		defer icmpConn.Close()

		msg := icmp.Message{
			Type: ipv4.ICMPTypeEcho,
			Code: 0,
			Body: &icmp.Echo{
				ID:   os.Getpid() & 0xffff,
				Seq:  1,
				Data: []byte("PING"),
			},
		}

		wireBytes, err := msg.Marshal(nil)
		if err != nil {
			log.Fatalf("marshal icmp: %v", err)
		}

		dst := &net.IPAddr{IP: e.dstIPv4.AsSlice()}

		<- ch


		pingCnt := 5
		pingInterval := 500*time.Millisecond

		pingLoop:
		for i := 0; i < pingCnt; i++{

			select {
	        case value, ok := <-ch:
	            if !ok || value == StaAwake {
	                goto staAwaken
	            }
	        default:
	        }

	        if _, err := icmpConn.WriteTo(wireBytes, dst); err != nil {
				log.Fatalf("write icmp: %v", err)
			}

	        timer := time.NewTimer(pingInterval)

	        for {
	            select {
	            case value := <-ch:
	                if value == StaAwake {
	                    timer.Stop()
	                    goto staAwaken
	                }

	            case <-timer.C:
	                continue pingLoop
	            }
	        }
		}
		log.Fatalf("sta awake was not detected")
	}


	staAwaken:

	// <- ch

	// log.Println("proceeding with injection")

	startTime := time.Now()
	endTime   := startTime.Add(e.duration)
	deadline  := startTime
	for i := 0; (e.frameCount != 0 && i < e.frameCount) || (e.frameCount == 0); i++ {

		sendTime := time.Now()
		if err := txHandle.WritePacketData(frameBytes); err != nil {
			log.Fatalf("error sending a frame: %v", err)
		}
		// if i == 0 {
		// 	log.Printf("first submission time: %v", sendTime)
		// }

        deviation := sendTime.Sub(deadline)
		if i > 0 && deviation > 100*time.Microsecond {
			fmt.Printf(
                "iteration %d missed deadline by %v\n",
                i, deviation,
            )
		}

		deadline = startTime.Add(time.Duration(i+1)*e.frameInterval)
		if e.duration != 0 && deadline.After(endTime){
			break
		}
		waitUntil(deadline)
    }
}

func (e EliciTest) run() {

	ch := make(chan ElicitState)
	go e.sender(ch)

	// rxHandle, err := pcap.OpenLive(ifaceMon, 65535, false, pcap.BlockForever)
	// if err != nil {
	// 	log.Fatalf("open %s: %v", ifaceMon, err)
	// }
	// defer rxHandle.Close()

	inactive, err := pcap.NewInactiveHandle(ifaceMon)
	if err != nil {
	    log.Fatal(err)
	}
	defer inactive.CleanUp()

	if err := inactive.SetSnapLen(65535); err != nil {
	    log.Fatal(err)
	}

	if err := inactive.SetTimeout(pcap.BlockForever); err != nil {
	    log.Fatal(err)
	}

	if err := inactive.SetImmediateMode(true); err != nil {
	    log.Fatal(err)
	}

	rxHandle, err := inactive.Activate()
	if err != nil {
	    log.Fatal(err)
	}
	defer rxHandle.Close()

	linkType := rxHandle.LinkType()
	source := gopacket.NewPacketSource(rxHandle, linkType)

	bpfFilter := fmt.Sprintf(`
		wlan addr2 %s or wlan addr1 %s or 
		wlan addr2 %s or wlan addr1 %s
		`, e.src, e.src, e.dst, e.dst)
	if err := rxHandle.SetBPFFilter(bpfFilter); err != nil {
	    log.Fatal(err)
	}

	if e.pingWakeup {
		// bpfFilter := fmt.Sprintf("wlan addr2 %s", e.dst)
		// if err := rxHandle.SetBPFFilter(bpfFilter); err != nil {
		// 	log.Fatalf("Error setting bpf filter: %v", err)
		// }

		ch <- RxHandlerReady
		pingStart := time.Now()

		for {
		    packet, err := source.NextPacket()
		    // readTime := time.Now()

		    if err != nil {
		        log.Fatal(err)
		    }

		    if packet.Metadata().Timestamp.Before(pingStart) {
		        continue
		    }

		    if frame, ok := packet.Layer(layers.LayerTypeDot11).(*layers.Dot11); ok {
		        if bytes.Equal(frame.Address2, e.dst) {

		            // detectedTime := time.Now()

		            ch <- StaAwake

		            // notifiedTime := time.Now()

		            // log.Printf(
		            //     "Detected time: %v",
		            //     detectedTime,
		            // )

		            break
		        }
		    }
		}	

	}

	// meas := time.Now()
	// bpfFilter := fmt.Sprintf(`
	// 	wlan addr2 %s or wlan addr1 %s or 
	// 	wlan addr2 %s or wlan addr1 %s
	// 	`, e.src, e.src, e.dst, e.dst)
	// if err := rxHandle.SetBPFFilter(bpfFilter); err != nil {
	//     log.Fatal(err)
	// }
	// elapsed := time.Since(meas)
	// log.Printf("bpffilterset time: %s\n", elapsed)

	// ch <- RxHandlerReady
	// startTime := time.Now()
	for {
	    packet, err := source.NextPacket()
	    if err != nil {
	        log.Fatal(err)
	    }

	    // if packet.Metadata().Timestamp.Before(startTime) {
	    //     continue
	    // }

	    // examination

	    if frame, ok := packet.Layer(layers.LayerTypeDot11).(*layers.Dot11); ok {
		    timestamp := packet.Metadata().Timestamp.Format("15:04:05.000000")
			fmt.Printf("%s  %5d bytes", timestamp, len(packet.Data()))
		    fmt.Printf("%20v  TA: %6v  RA: %6v",
		        frame.Type,
		        frame.Address2,
		        frame.Address1,
		    )

			fmt.Println()
		}

		// stats, err := rxHandle.Stats()
		// if err != nil {
		//     log.Fatal(err)
		// }

		// fmt.Printf("Received: %d\n", stats.PacketsReceived)
		// fmt.Printf("Dropped: %d\n", stats.PacketsDropped)
		// fmt.Printf("Interface dropped: %d\n", stats.PacketsIfDropped)

	}

}



func NewEliciTest(src string, count int, interval time.Duration, duration time.Duration) *EliciTest{

	if (count != 0) && (duration != 0) {
		log.Fatalf("count and duration can not be both non-zero. count: %v, duration: %v", count, duration)
	} else if (count == 0) && (duration == 0) {
		log.Fatalf("count and duration can not be both zeros")
	}
	
	apMac, err := getIfaceMac(ifaceAP)
	if err != nil {
		log.Fatalf("error getting ap mac: %v", err)
	}

	var srcMac net.HardwareAddr
	if src == "" {
		srcMac = apMac
	} else {
		srcMac, err = net.ParseMAC(src)
		if err != nil {
			log.Fatalf("invalid MAC address %v: %v", src, err)
		}
	}

	macs, err := getConnectedClients(ifaceAP)
	if err != nil {
		log.Fatalf("error getting client Mac addresses: %v", err)
	}

	if len(macs) == 0 {
		log.Fatalf("no associated client")
	} 
	if len(macs) > 1 {
		log.Fatalf("more than one associated client: %v", macs)
	}

	ip, err := findIPv4ByMAC(dnsLeases, macs[0])
	if err != nil {
		log.Fatalf("DNS Lookup failed for client %v: %v", macs[0], err)
	}

	fmt.Printf("Using src: %v, dst: %v, count: %v, interval: %v\n", srcMac, macs[0], count, interval)

	return &EliciTest{
		src:			srcMac,
		dst:			macs[0],
		dstIPv4:		ip,
		frameCount:		count,
		frameInterval:	interval,
		duration:		duration,
		apMac:			apMac,
		pingWakeup:		true,
	}
}

