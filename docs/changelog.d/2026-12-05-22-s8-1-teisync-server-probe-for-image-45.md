change: §8.1: `teisync-server probe` for image health checks; the image runs as nonroot and is built for amd64 and arm64; WebSocket read buffers start at 8 KiB (idle connection about 20 KiB on the server); R1 load test, 10,000 devices
why: Run teisync in production (#45, B2)
