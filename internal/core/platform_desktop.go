//go:build !android && !ios && !darwin && !windows

package core

func preparePlatform(config []byte) ([]byte, func(), error) { return config, func() {}, nil }
