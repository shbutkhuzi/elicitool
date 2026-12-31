package main

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"time"
	"bytes"
	"os"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)


type EliciTest struct{
	elicitFrames  		[]*ElicitFrame
	dstMac  			net.HardwareAddr
	dstIPv4				netip.Addr
	apMac				net.HardwareAddr
	pingWakeup 			bool
	initialInterval 	time.Duration
}

type ElicitState int

const (
	RxHandlerReady ElicitState = iota
	StaAwake
	TxDone
)

func (e EliciTest) sender(ch chan ElicitState) {

	txHandle, err := pcap.OpenLive(ifaceMon, 65535, true, pcap.BlockForever)
	if err != nil {
	    log.Fatal(err)
	}
	defer txHandle.Close()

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

		if value := <- ch; value != RxHandlerReady {
			log.Fatalf("Unexpected channel value in sender: %v\n", value)
		}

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
	endTime   := startTime
	for i, f := range e.elicitFrames {
		f.nextSubmissionDeadline = startTime.Add(time.Duration(i)*e.initialInterval)

		if f.injectionCount != 0 {
			f.injectionEnd = f.nextSubmissionDeadline.Add(time.Duration(f.injectionCount)*f.injectionInterval)
		} else {
			f.injectionEnd = f.nextSubmissionDeadline.Add(f.injectionDuration)
		}

		if f.injectionEnd.After(endTime) {
			endTime = f.injectionEnd
		}
		// fmt.Printf("frame %d nextSubmissionDeadline: %v\n", i, f.nextSubmissionDeadline)
	}

	// fmt.Printf("startTime: %v, endTime: %v\n", startTime, endTime)
	// fmt.Printf("first frame submission deadline: %v\n", e.elicitFrames[0].nextSubmissionDeadline)

	frameIndex := 0
	nextDeadline := e.elicitFrames[0].nextSubmissionDeadline
	for i := 0; nextDeadline.Before(endTime); i++ {
		// fmt.Printf("about to submit frameIndex %d at time %v\n", frameIndex, e.elicitFrames[frameIndex].nextSubmissionDeadline)
		waitUntil(nextDeadline)

		sendTime := time.Now()
		if err := txHandle.WritePacketData(e.elicitFrames[frameIndex].frameBytes); err != nil {
			fmt.Errorf("error submitting a frame: %v", err)
		}
		deviation := sendTime.Sub(nextDeadline)
		// fmt.Printf("iteration %d deviation %v\n", i, deviation)
		if deviation > 100*time.Microsecond {
			fmt.Printf(
                "iteration %d missed deadline by %v\n",
                i, deviation,
            )
		}

		e.elicitFrames[frameIndex].
			nextSubmissionDeadline = e.elicitFrames[frameIndex].
										nextSubmissionDeadline.
										Add(e.elicitFrames[frameIndex].injectionInterval)

		// fmt.Printf("next submission deadline of frame %d: %v\n", frameIndex, e.elicitFrames[frameIndex].nextSubmissionDeadline)

		frameIndex, nextDeadline = findEarliestFrame(endTime, e.elicitFrames)
		// fmt.Printf("preparing frameIndex: %d, nextDeadline: %v\n", frameIndex, nextDeadline)
	}

	ch <- TxDone
}

func findEarliestFrame(endTime time.Time, elicitFrames []*ElicitFrame) (int, time.Time) {

	earliest := endTime.Add(time.Nanosecond)
	frameIndex := -1
	first := true

	for i, f := range elicitFrames {
		if !f.injectionEnd.After(endTime) && f.nextSubmissionDeadline.Before(f.injectionEnd) {
			if first {
				earliest = f.nextSubmissionDeadline
				frameIndex = i
				first = false
			} else if f.nextSubmissionDeadline.Before(earliest) {
				earliest = f.nextSubmissionDeadline
				frameIndex = i
			}
		}
	}

	return frameIndex, earliest
}

func (e EliciTest) run() {

	ch := make(chan ElicitState)
	go e.sender(ch)

	rxStatHandle, err := pcap.OpenLive(ifaceMon, 65535, true, pcap.BlockForever)
	if err != nil {
	    log.Fatal(err)
	}
	defer rxStatHandle.Close()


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

	// BPF filter
	conditions := []string{fmt.Sprintf("(wlan addr2 %s or wlan addr1 %s)", e.dstMac, e.dstMac)}
	for _, f := range e.elicitFrames {
		condition := fmt.Sprintf("(wlan addr2 %s or wlan addr1 %s)", f.srcMac, f.srcMac)
		conditions = append(conditions, condition)
	}
	bpfFilter := strings.Join(conditions, " or ")

	// fmt.Printf("BPF filter: %v\n", bpfFilter)

	if err := rxHandle.SetBPFFilter(bpfFilter); err != nil {
	    log.Fatal(err)
	}

	if e.pingWakeup {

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
		        if bytes.Equal(frame.Address2, e.dstMac) {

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

	// ch <- RxHandlerReady
	// startTime := time.Now()

	packets := source.Packets()

	examineLoop:
	for {
	    select {
	    case packet, ok := <-packets:
	        if !ok {
	            return
	        }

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

			// if rt, ok := packet.Layer(layers.LayerTypeRadioTap).(*layers.RadioTap); ok {
			//     for _, vendor := range rt.VendorValues {
			//         fmt.Printf("OUI: %x ", vendor.OUI)
			//         fmt.Printf("SubNamespace: %d ", vendor.SubNamespace)
			//         fmt.Printf("SkipLength: %d ", vendor.SkipLength)
			//         fmt.Printf("Contents: %x\n", vendor.Contents)
			//     }
			// }
			
			if vendor := decodeNexmonVendor(packet); vendor != nil {
			    fmt.Printf("SubNamespace: %d ", vendor.SubNamespace)
			    fmt.Printf("Payload: %x\n", vendor.Contents)
			}

	    case value, ok := <-ch:
	        if !ok {
	            return
	        }

	        if value != TxDone {
	            log.Fatalf("Unexpected channel value: %v\n", value)
	        } else {
	        	break examineLoop
	        }
	    }
	}

	woBPFstats, err := rxStatHandle.Stats()
	if err != nil {
	    log.Fatal(err)
	}

	wBPFstats, err := rxHandle.Stats()
	if err != nil {
	    log.Fatal(err)
	}

	fmt.Printf("Packet ratio: %d/%d examined/all\n", wBPFstats.PacketsReceived, woBPFstats.PacketsReceived)

	for {}

	// fmt.Printf("Wo BPF Received: %5d Dropped: %5d Iface Dropped: %5d\n", woBPFstats.PacketsReceived, woBPFstats.PacketsDropped, woBPFstats.PacketsIfDropped)
	// fmt.Printf("W  BPF Received: %5d Dropped: %5d Iface Dropped: %5d\n", wBPFstats.PacketsReceived, wBPFstats.PacketsDropped, wBPFstats.PacketsIfDropped)


	// for {
	//     packet, err := source.NextPacket()
	//     if err != nil {
	//         log.Fatal(err)
	//     }

	//     // if packet.Metadata().Timestamp.Before(startTime) {
	//     //     continue
	//     // }

	//     // examination

	//     if frame, ok := packet.Layer(layers.LayerTypeDot11).(*layers.Dot11); ok {
	// 	    timestamp := packet.Metadata().Timestamp.Format("15:04:05.000000")
	// 		fmt.Printf("%s  %5d bytes", timestamp, len(packet.Data()))
	// 	    fmt.Printf("%20v  TA: %6v  RA: %6v",
	// 	        frame.Type,
	// 	        frame.Address2,
	// 	        frame.Address1,
	// 	    )

	// 		fmt.Println()
	// 	}

	// 	// stats, err := rxHandle.Stats()
	// 	// if err != nil {
	// 	//     log.Fatal(err)
	// 	// }

	// 	// fmt.Printf("Received: %d\n", stats.PacketsReceived)
	// 	// fmt.Printf("Dropped: %d\n", stats.PacketsDropped)
	// 	// fmt.Printf("Interface dropped: %d\n", stats.PacketsIfDropped)

	// }

}

func NewEliciTest(elicitFrames []*ElicitFrame, initialInterval time.Duration, pingWakeup bool, targetMac net.HardwareAddr) *EliciTest{
	
	apMac, err := getIfaceMac(ifaceAP)
	if err != nil {
		log.Fatalf("error getting ap mac: %v", err)
	}

	clientMacs, err := getConnectedClients(ifaceAP)
	if err != nil {
		log.Fatalf("Error getting client Mac addresses: %v", err)
	}

	if len(clientMacs) == 0 {
		log.Fatalf("No associated client")
	} else if len(clientMacs) > 1 && targetMac == nil{
		log.Fatalf("More than one associated client and no targetMac. Associated clients: %v", clientMacs)
	} else if len(clientMacs) > 1 && targetMac != nil{
		found := false
		for _, clientMac := range clientMacs {
			if bytes.Equal(targetMac, clientMac){
				found = true
				break
			}
		}
		if !found {
			log.Fatalf("targetMac %v was not found among associated clients: %v", targetMac, clientMacs)
		}
	} else {
		targetMac = clientMacs[0]
	}

	var dstMac net.HardwareAddr

 	for i, f := range elicitFrames {

 		if f.dstMac == nil {
 			f.dstMac = targetMac
 		}

 		if i == 0 {
 			dstMac = f.dstMac
 			if targetMac != nil && !bytes.Equal(targetMac, dstMac) {
 				log.Fatalf("targetMac (%v) differs from dstMac (%v) of frame %v", targetMac, f.dstMac, i)
 			}
 		} else if !bytes.Equal(dstMac, f.dstMac) {
 			log.Fatalf("Frame %d contains destination Mac address - %v that is different of frame 0 - %v", i, f.dstMac, dstMac)
 		}

 		if f.srcMac == nil {
 			f.srcMac = apMac
 		}

 		if err := f.build(); err != nil {
 			log.Fatalf("Error while building frame: %v", err)
 		}
	}

	dstIPv4, err := findIPv4ByMAC(dnsLeases, targetMac)
	if err != nil {
		log.Fatalf("DNS Lookup failed for client %v: %v", targetMac, err)
	}

	return &EliciTest {
		elicitFrames:  		elicitFrames,
		dstMac:  			targetMac,
		dstIPv4:			dstIPv4,
		apMac:				apMac,
		pingWakeup: 		pingWakeup,
		initialInterval: 	initialInterval,
	}
}


// func NewEliciTest(src string, count int, interval time.Duration, duration time.Duration) *EliciTest{

// 	if (count != 0) && (duration != 0) {
// 		log.Fatalf("count and duration can not be both non-zero. count: %v, duration: %v", count, duration)
// 	} else if (count == 0) && (duration == 0) {
// 		log.Fatalf("count and duration can not be both zeros")
// 	}
	
// 	apMac, err := getIfaceMac(ifaceAP)
// 	if err != nil {
// 		log.Fatalf("error getting ap mac: %v", err)
// 	}

// 	var srcMac net.HardwareAddr
// 	if src == "" {
// 		srcMac = apMac
// 	} else {
// 		srcMac, err = net.ParseMAC(src)
// 		if err != nil {
// 			log.Fatalf("invalid MAC address %v: %v", src, err)
// 		}
// 	}

// 	macs, err := getConnectedClients(ifaceAP)
// 	if err != nil {
// 		log.Fatalf("error getting client Mac addresses: %v", err)
// 	}

// 	if len(macs) == 0 {
// 		log.Fatalf("no associated client")
// 	} 
// 	if len(macs) > 1 {
// 		log.Fatalf("more than one associated client: %v", macs)
// 	}

// 	ip, err := findIPv4ByMAC(dnsLeases, macs[0])
// 	if err != nil {
// 		log.Fatalf("DNS Lookup failed for client %v: %v", macs[0], err)
// 	}

// 	fmt.Printf("Using src: %v, dst: %v, count: %v, interval: %v\n", srcMac, macs[0], count, interval)

// 	return &EliciTest{
// 		src:			srcMac,
// 		dst:			macs[0],
// 		dstIPv4:		ip,
// 		frameCount:		count,
// 		frameInterval:	interval,
// 		duration:		duration,
// 		apMac:			apMac,
// 		pingWakeup:		true,
// 	}
// }

