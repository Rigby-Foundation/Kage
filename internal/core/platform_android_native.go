//go:build android

package core

import "github.com/Rigby-Foundation/Kage/internal/android"

func preparePlatform(config []byte, _ LogSink) ([]byte, func(), error) {
	cleanup, err := android.StartTunnel(config)
	return config, cleanup, err
}
