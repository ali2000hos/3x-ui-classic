package xray

import (
	"context"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// One connection to the running core, shared by every caller: a connection per call
// cost a TCP and HTTP/2 handshake for every job run and every client change.
var apiConn struct {
	sync.Mutex
	addr string
	conn *grpc.ClientConn
}

func sharedAPIConn(addr string) (*grpc.ClientConn, error) {
	apiConn.Lock()
	defer apiConn.Unlock()
	if apiConn.conn != nil && apiConn.addr == addr {
		return apiConn.conn, nil
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUnaryInterceptor(dropWhenUnavailable))
	if err != nil {
		return nil, err
	}
	closeAPIConnLocked()
	apiConn.addr, apiConn.conn = addr, conn
	return conn, nil
}

// dropWhenUnavailable forgets a broken connection, so the next call dials again
// instead of waiting out gRPC's reconnect back-off.
func dropWhenUnavailable(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	err := invoker(ctx, method, req, reply, cc, opts...)
	if status.Code(err) == codes.Unavailable {
		apiConn.Lock()
		if apiConn.conn == cc {
			closeAPIConnLocked()
		}
		apiConn.Unlock()
	}
	return err
}

// resetAPIConn is called when a core starts: the old connection belongs to the old one.
func resetAPIConn() {
	apiConn.Lock()
	defer apiConn.Unlock()
	closeAPIConnLocked()
}

func closeAPIConnLocked() {
	if apiConn.conn != nil {
		apiConn.conn.Close()
		apiConn.conn = nil
	}
}
