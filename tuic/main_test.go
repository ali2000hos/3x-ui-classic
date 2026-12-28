package tuic

import (
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/op/go-logging"
	"testing"
)

func TestMain(m *testing.M) { logger.InitLogger(logging.DEBUG); m.Run() }
