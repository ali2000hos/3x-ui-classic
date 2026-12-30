package coremgr

import (
	"os/exec"
	"testing"
	"time"
)

// A thread that ends takes the children it started with it, by their parent-death signal.
func TestConfinedStartSparesOtherCores(t *testing.T) {
	var cores []*child
	for range 4 {
		cmd := exec.Command("sleep", "60")
		isolate(cmd)
		if e := cmd.Start(); e != nil {
			t.Skip("no sleep:", e)
		}
		c := &child{cmd: cmd, done: make(chan struct{})}
		go func() { cmd.Wait(); close(c.done) }()
		defer c.stop()
		cores = append(cores, c)
	}
	t.Setenv("XUI_MIERU_UNCONFINED", "true") // the point here is the thread, on any kernel
	for range 40 {
		cmd, done := exec.Command("true"), make(chan struct{})
		if e := startConfined(cmd, 1, done); e != nil {
			t.Fatal(e)
		}
		cmd.Wait()
		close(done)
	}
	time.Sleep(100 * time.Millisecond)
	for n, c := range cores {
		if !c.alive() {
			t.Error("core", n, "ended with another one")
		}
	}
}
