package main

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestRequiredRetryAfterConnectivityReturns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		id := "p1"
		changes := 0
		r := &requiredRetries{changed: func() { changes++ }}
		call := r.follow(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, func() string { return id })
		start := func() { call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_REQUIRED_ISLETS_STARTED}) }
		retry := func() uint64 {
			synctest.Wait()
			return call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}).RequiredIsletsRetry
		}
		r.online()
		if retry() != 0 {
			t.Fatal("no attempt yet")
		}
		start()
		time.Sleep(10 * time.Second)
		r.online()
		time.Sleep(49 * time.Second)
		r.online()
		if retry() != 0 {
			t.Fatal("early retry")
		}
		time.Sleep(time.Second)
		if retry() != 1 || changes != 1 {
			t.Fatal("missed the return of Internet")
		}
		r.online()
		id = "p2"
		if retry() != 0 || changes != 1 {
			t.Fatal("retry leaked to another session")
		}
		start()
		r.online()
		time.Sleep(30 * time.Second)
		start()
		time.Sleep(time.Minute)
		if retry() != 0 {
			t.Fatal("old timer survived another attempt")
		}
		r.online()
		if retry() != 2 || changes != 2 {
			t.Fatal("no immediate retry")
		}
	})
}
