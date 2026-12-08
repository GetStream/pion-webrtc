// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package webrtc

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/logging"
	"github.com/pion/transport/v5/test"
	"github.com/stretchr/testify/assert"
)

func TestICETransport_StartContextClosesOnCancel(t *testing.T) {
	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	api := NewAPI()
	gatherer, err := api.NewICEGatherer(ICEGatherOptions{})
	assert.NoError(t, err)

	remoteGatherer, err := api.NewICEGatherer(ICEGatherOptions{})
	assert.NoError(t, err)

	params, err := remoteGatherer.GetLocalParameters()
	assert.NoError(t, err)
	defer func() {
		assert.NoError(t, remoteGatherer.Close())
	}()

	transport := api.NewICETransport(gatherer)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	controlling := ICERoleControlling
	err = transport.StartContext(ctx, nil, params, &controlling)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, ICEGathererStateClosed, gatherer.State())
	assert.Nil(t, gatherer.getAgent())
}

func TestICETransport_StartContextClearsCancelOnRoleError(t *testing.T) {
	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	api := NewAPI()
	gatherer, err := api.NewICEGatherer(ICEGatherOptions{})
	assert.NoError(t, err)
	defer func() {
		assert.NoError(t, gatherer.Close())
	}()

	remoteGatherer, err := api.NewICEGatherer(ICEGatherOptions{})
	assert.NoError(t, err)
	defer func() {
		assert.NoError(t, remoteGatherer.Close())
	}()

	params, err := remoteGatherer.GetLocalParameters()
	assert.NoError(t, err)

	transport := api.NewICETransport(gatherer)
	role := ICERoleUnknown
	err = transport.StartContext(context.Background(), nil, params, &role)
	assert.ErrorIs(t, err, errICERoleUnknown)
	assert.Nil(t, transport.ctxCancel)
	assert.NotEqual(t, ICEGathererStateClosed, gatherer.State())
	assert.NotNil(t, gatherer.getAgent())
}

func TestICETransport_StartContextStopDoesNotReportCallerCancel(t *testing.T) {
	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	api := NewAPI()
	gatherer, err := api.NewICEGatherer(ICEGatherOptions{})
	assert.NoError(t, err)

	remoteGatherer, err := api.NewICEGatherer(ICEGatherOptions{})
	assert.NoError(t, err)
	defer func() {
		assert.NoError(t, remoteGatherer.Close())
	}()

	params, err := remoteGatherer.GetLocalParameters()
	assert.NoError(t, err)

	transport := api.NewICETransport(gatherer)
	controlling := ICERoleControlling
	errCh := make(chan error, 1)
	go func() {
		errCh <- transport.StartContext(context.Background(), nil, params, &controlling)
	}()

	if !assert.Eventually(t, func() bool {
		transport.lock.RLock()
		defer transport.lock.RUnlock()

		return transport.ctxCancel != nil
	}, time.Second, time.Millisecond) {
		return
	}

	assert.NoError(t, transport.Stop())

	select {
	case err = <-errCh:
		assert.Error(t, err)
		assert.NotErrorIs(t, err, context.Canceled)
		assert.True(t, errors.Is(err, ice.ErrCanceledByCaller) || errors.Is(err, ice.ErrClosed), "expected ICE shutdown error, got %v", err)
	case <-time.After(time.Second):
		assert.FailNow(t, "StartContext did not return after Stop")
	}
}

func TestICETransport_OnConnectionStateChange(t *testing.T) {
	report := test.CheckRoutines(t)
	defer report()

	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	pcOffer, pcAnswer, err := newPair()
	assert.NoError(t, err)

	var (
		iceComplete             sync.WaitGroup
		peerConnectionConnected sync.WaitGroup
	)
	iceComplete.Add(2)
	peerConnectionConnected.Add(2)

	onIceComplete := func(s ICETransportState) {
		if s == ICETransportStateConnected {
			iceComplete.Done()
		}
	}
	pcOffer.SCTP().Transport().ICETransport().OnConnectionStateChange(onIceComplete)
	pcAnswer.SCTP().Transport().ICETransport().OnConnectionStateChange(onIceComplete)

	onConnected := func(s PeerConnectionState) {
		if s == PeerConnectionStateConnected {
			peerConnectionConnected.Done()
		}
	}
	pcOffer.OnConnectionStateChange(onConnected)
	pcAnswer.OnConnectionStateChange(onConnected)

	assert.NoError(t, signalPair(pcOffer, pcAnswer))
	iceComplete.Wait()
	peerConnectionConnected.Wait()

	closePairNow(t, pcOffer, pcAnswer)
}

func TestICETransport_OnSelectedCandidatePairChange(t *testing.T) {
	report := test.CheckRoutines(t)
	defer report()

	lim := test.TimeOut(time.Second * 30)
	defer lim.Stop()

	pcOffer, pcAnswer, err := newPair()
	assert.NoError(t, err)

	iceComplete := make(chan bool)
	pcAnswer.OnICEConnectionStateChange(func(iceState ICEConnectionState) {
		if iceState == ICEConnectionStateConnected {
			time.Sleep(3 * time.Second)
			close(iceComplete)
		}
	})

	senderCalledCandidateChange := int32(0)
	pcOffer.SCTP().Transport().ICETransport().OnSelectedCandidatePairChange(func(*ICECandidatePair) {
		atomic.StoreInt32(&senderCalledCandidateChange, 1)
	})

	assert.NoError(t, signalPair(pcOffer, pcAnswer))
	<-iceComplete

	assert.NotEmpty(t, atomic.LoadInt32(&senderCalledCandidateChange), "Sender ICETransport OnSelectedCandidateChange was never called")

	closePairNow(t, pcOffer, pcAnswer)
}

func TestICETransport_GetSelectedCandidatePair(t *testing.T) {
	offerer, answerer, err := newPair()
	assert.NoError(t, err)

	peerConnectionConnected := untilConnectionState(PeerConnectionStateConnected, offerer, answerer)

	offererSelectedPair, err := offerer.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
	assert.NoError(t, err)
	assert.Nil(t, offererSelectedPair)
	_, statsAvailable := offerer.SCTP().Transport().ICETransport().GetSelectedCandidatePairStats()
	assert.False(t, statsAvailable)

	answererSelectedPair, err := answerer.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
	assert.NoError(t, err)
	assert.Nil(t, answererSelectedPair)
	_, statsAvailable = answerer.SCTP().Transport().ICETransport().GetSelectedCandidatePairStats()
	assert.False(t, statsAvailable)

	assert.NoError(t, signalPair(offerer, answerer))
	<-peerConnectionConnected

	offererSelectedPair, err = offerer.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
	assert.NoError(t, err)
	assert.NotNil(t, offererSelectedPair)
	_, statsAvailable = offerer.SCTP().Transport().ICETransport().GetSelectedCandidatePairStats()
	assert.True(t, statsAvailable)

	answererSelectedPair, err = answerer.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
	assert.NoError(t, err)
	assert.NotNil(t, answererSelectedPair)
	_, statsAvailable = answerer.SCTP().Transport().ICETransport().GetSelectedCandidatePairStats()
	assert.True(t, statsAvailable)

	closePairNow(t, offerer, answerer)
}

func TestICETransport_GetLocalAndRemoteParameters(t *testing.T) {
	offerer, answerer, err := newPair()
	assert.NoError(t, err)

	_, err = offerer.SCTP().Transport().ICETransport().GetRemoteParameters()
	assert.Error(t, err, errICEAgentNotExist)

	peerConnectionConnected := untilConnectionState(PeerConnectionStateConnected, offerer, answerer)

	assert.NoError(t, signalPair(offerer, answerer))
	<-peerConnectionConnected

	offerLocalParameters, err := offerer.SCTP().Transport().ICETransport().GetLocalParameters()
	assert.NoError(t, err)

	offerRemoteParameters, err := offerer.SCTP().Transport().ICETransport().GetRemoteParameters()
	assert.NoError(t, err)

	answerLocalParameters, err := answerer.SCTP().Transport().ICETransport().GetLocalParameters()
	assert.NoError(t, err)

	answerRemoteParameters, err := answerer.SCTP().Transport().ICETransport().GetRemoteParameters()
	assert.NoError(t, err)

	assert.Equal(t, offerLocalParameters.UsernameFragment, answerRemoteParameters.UsernameFragment)
	assert.Equal(t, offerLocalParameters.Password, answerRemoteParameters.Password)
	assert.Equal(t, answerLocalParameters.UsernameFragment, offerRemoteParameters.UsernameFragment)
	assert.Equal(t, answerLocalParameters.Password, offerRemoteParameters.Password)

	closePairNow(t, offerer, answerer)
}

func TestICETransport_DispatchPacket(t *testing.T) {
	iceTransport := NewICETransport(nil, logging.NewDefaultLoggerFactory())

	dtls12Packet := []byte{22, 0xfe, 0xfd, 0}
	dtls13Packet := []byte{0x2f, 1, 2, 3} // DTLS 1.3 unified header, epoch 3
	rtpPacket := []byte{0x80, 96, 0, 1}
	rtcpPacket := []byte{0x80, 200, 0, 1}

	// Packets that arrive before their handler exists are queued.
	for _, packet := range [][]byte{dtls12Packet, rtpPacket, dtls13Packet, rtcpPacket} {
		iceTransport.dispatchPacket(packet)
	}

	var dtlsPackets [][]byte
	dtlsClosed := 0
	iceTransport.setDTLSHandler(func(packet []byte) error {
		dtlsPackets = append(dtlsPackets, append([]byte(nil), packet...))

		return nil
	}, func() { dtlsClosed++ })
	assert.Equal(t, [][]byte{dtls12Packet, dtls13Packet}, dtlsPackets)

	srtpEndpoint := iceTransport.newEndpoint(iceEndpointSRTP)
	srtcpEndpoint := iceTransport.newEndpoint(iceEndpointSRTCP)
	buf := make([]byte, 16)
	n, err := srtpEndpoint.Read(buf)
	assert.NoError(t, err)
	assert.Equal(t, rtpPacket, buf[:n])
	n, err = srtcpEndpoint.Read(buf)
	assert.NoError(t, err)
	assert.Equal(t, rtcpPacket, buf[:n])

	// Once a handler is set, packets go straight to it.
	iceTransport.dispatchPacket(dtls13Packet)
	assert.Len(t, dtlsPackets, 3)

	// Stopping the transport closes the endpoints and tells DTLS once.
	iceTransport.closeEndpoints()
	iceTransport.closeEndpoints()
	assert.Equal(t, 1, dtlsClosed)
	_, err = srtpEndpoint.Read(buf)
	assert.ErrorIs(t, err, io.EOF)
}

func TestICETransport_DispatchPacketPendingLimit(t *testing.T) {
	iceTransport := NewICETransport(nil, logging.NewDefaultLoggerFactory())

	for i := range maxPendingTransportPackets + 5 {
		iceTransport.dispatchPacket([]byte{22, byte(i)})
	}

	received := 0
	iceTransport.setDTLSHandler(func([]byte) error {
		received++

		return nil
	}, nil)
	assert.Equal(t, maxPendingTransportPackets, received)
}

// The ICE agent's SPED callback answers DTLS and names the remote address through
// getConn, from inside the agent's task loop, while haveRemoteCredentialsChange (on
// every renegotiation) and other methods hold the transport lock and wait for that
// loop. getConn must not wait for the transport lock, or the two deadlock.
func TestICETransport_GetConnDoesNotWaitForTheTransportLock(t *testing.T) {
	transport := NewICETransport(nil, logging.NewDefaultLoggerFactory())
	transport.lock.Lock()
	defer transport.lock.Unlock()

	done := make(chan struct{})
	go func() {
		_ = transport.getConn()
		_ = transport.remoteAddr()
		_, _ = transport.write([]byte{0})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		assert.Fail(t, "getConn waited for the transport lock")
	}
}

// StartContext must publish conn and start readLoop before waiting on t.lock:
// with SPED, StartAccept/StartDial already allows handleEmbeddedDTLS to finish
// DTLS while another goroutine holds t.lock (e.g. AddRemoteCandidate or
// renegotiation), so waiting on t.lock first would leave t.conn == nil (making
// SRTP/SCTP writes fail with io.ErrClosedPipe) and delay direct UDP reads.
func TestICETransport_StartContextPublishesConnBeforeTransportLock(t *testing.T) {
	report := test.CheckRoutines(t)
	defer report()

	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()

	api := NewAPI()
	gathererA, err := api.NewICEGatherer(ICEGatherOptions{})
	assert.NoError(t, err)
	gathererB, err := api.NewICEGatherer(ICEGatherOptions{})
	assert.NoError(t, err)

	gatherComplete := func(g *ICEGatherer) []ICECandidate {
		done := make(chan struct{})
		g.OnLocalCandidate(func(c *ICECandidate) {
			if c == nil {
				close(done)
			}
		})
		assert.NoError(t, g.Gather())
		<-done
		candidates, candErr := g.GetLocalCandidates()
		assert.NoError(t, candErr)

		return candidates
	}
	candsA := gatherComplete(gathererA)
	candsB := gatherComplete(gathererB)

	paramsA, err := gathererA.GetLocalParameters()
	assert.NoError(t, err)
	paramsB, err := gathererB.GetLocalParameters()
	assert.NoError(t, err)

	transportA := api.NewICETransport(gathererA)
	transportB := api.NewICETransport(gathererB)

	receivedDTLS := make(chan []byte, 1)
	transportA.setDTLSHandler(func(packet []byte) error {
		select {
		case receivedDTLS <- append([]byte(nil), packet...):
		default:
		}

		return nil
	}, nil)

	assert.NoError(t, transportA.SetRemoteCandidates(candsB))
	assert.NoError(t, transportB.SetRemoteCandidates(candsA))

	controlling := ICERoleControlling
	controlled := ICERoleControlled

	startAErr := make(chan error, 1)
	go func() {
		startAErr <- transportA.StartContext(context.Background(), nil, paramsB, &controlling)
	}()

	// Wait until StartContext on transportA has released t.lock and entered AwaitConnect.
	if !assert.Eventually(t, func() bool {
		transportA.lock.RLock()
		defer transportA.lock.RUnlock()

		return transportA.ctxCancel != nil
	}, 5*time.Second, time.Millisecond) {
		return
	}

	// Hold transportA.lock so StartContext cannot finish reacquiring it once ICE connects.
	transportA.lock.Lock()

	// Start transportB so ICE connects and transportA's AwaitConnect unblocks.
	assert.NoError(t, transportB.StartContext(context.Background(), nil, paramsA, &controlled))

	// Even while transportA.lock is still held, conn must be published and writable,
	// and readLoop must already be dispatching direct UDP packets.
	assert.Eventually(t, func() bool {
		return transportA.getConn() != nil
	}, 5*time.Second, time.Millisecond)

	_, writeErr := transportA.write([]byte{22, 0xfe, 0xfd, 0x01})
	assert.NoError(t, writeErr)

	wantPacket := []byte{22, 0xfe, 0xfd, 0x02}
	_, writeErr = transportB.write(wantPacket)
	assert.NoError(t, writeErr)

	select {
	case got := <-receivedDTLS:
		assert.Equal(t, wantPacket, got)
	case <-time.After(5 * time.Second):
		assert.Fail(t, "readLoop did not dispatch packet while transportA.lock was held")
	}

	transportA.lock.Unlock()
	assert.NoError(t, <-startAErr)

	assert.NoError(t, transportA.GracefulStop())
	assert.NoError(t, transportB.GracefulStop())
}
