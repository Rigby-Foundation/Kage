//go:build ios

package core

func preparePlatform(config []byte, _ LogSink) ([]byte, func(), error) {
	return config, func() {}, nil
}
