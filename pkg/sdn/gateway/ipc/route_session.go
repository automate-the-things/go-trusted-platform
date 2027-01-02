// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package ipc

import (
	"context"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/rib"
)

// routeSessions knows the connection each route producer registered on last.
// The producer's session ends with that connection.
type routeSessions struct {
	mu    sync.Mutex
	conns map[rib.Producer]*boundConn
}

// boundConnOf is the bound connection ctx came on, or nil.
func boundConnOf(ctx context.Context) *boundConn {
	pr, ok := peer.FromContext(ctx)
	if !ok {
		return nil
	}
	info, ok := pr.AuthInfo.(boundAuthInfo)
	if !ok {
		return nil
	}
	return info.conn
}

// registerProducer registers producer with owner on the connection ctx came
// on, and tells the owner that the producer is lost when that connection ends.
// A producer that has registered on a newer connection by then is not lost.
func (s *Server) registerProducer(ctx context.Context, owner RouteOwner, producer rib.Producer) (rib.Session, error) {
	conn := boundConnOf(ctx)
	if conn == nil {
		return rib.Session{}, status.Error(codes.PermissionDenied, "a route producer registers on a connection bound to its process")
	}
	s.routes.mu.Lock()
	defer s.routes.mu.Unlock()
	select {
	case <-conn.ended:
		return rib.Session{}, status.Error(codes.Unavailable, "the connection has ended")
	default:
	}
	if earlier := s.routes.conns[producer]; earlier != nil && earlier != conn {
		select {
		case <-earlier.ended:
			// Its loss comes before this registration, also if
			// awaitProducerEnd has not run yet.
			s.loseProducerLocked(owner, producer)
		default:
		}
	}
	session, err := owner.StartSession(producer)
	if err != nil {
		return rib.Session{}, routeError(err)
	}
	if s.routes.conns[producer] == conn {
		return session, nil
	}
	if s.routes.conns == nil {
		s.routes.conns = make(map[rib.Producer]*boundConn)
	}
	s.routes.conns[producer] = conn
	go s.awaitProducerEnd(producer, conn)
	return session, nil
}

// awaitProducerEnd reports producer as lost once conn has ended.
func (s *Server) awaitProducerEnd(producer rib.Producer, conn *boundConn) {
	<-conn.ended
	s.routes.mu.Lock()
	defer s.routes.mu.Unlock()
	if s.routes.conns[producer] != conn {
		return
	}
	owner, err := s.routeOwner()
	if err != nil {
		// Without a running route owner there is no registration to lose.
		delete(s.routes.conns, producer)
		return
	}
	s.loseProducerLocked(owner, producer)
}

// loseProducerLocked reports producer as lost with the connection it registered
// on last. The caller holds routes.mu.
func (s *Server) loseProducerLocked(owner RouteOwner, producer rib.Producer) {
	delete(s.routes.conns, producer)
	// The one refusal for a producer it registered is that the owner does not
	// run, and then it holds no registration.
	_ = owner.Lost(producer)
}
