#!/usr/bin/env python3
import asyncio
import logging

HOST = "127.0.0.1"
PORT = 18444
UPSTREAM_HOST = "127.0.0.1"
UPSTREAM_PORT = 18443

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

async def pipe(reader, writer):
    try:
        while data := await reader.read(16384):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        writer.close()

async def handle(reader, writer):
    upstream_writer = None
    try:
        upstream_reader, upstream_writer = await asyncio.wait_for(
            asyncio.open_connection(UPSTREAM_HOST, UPSTREAM_PORT), timeout=5
        )
        tasks = [
            asyncio.create_task(pipe(reader, upstream_writer)),
            asyncio.create_task(pipe(upstream_reader, writer)),
        ]
        await asyncio.gather(*tasks)
    except (ConnectionError, OSError, asyncio.TimeoutError):
        logging.warning("Relay connection failed; details omitted")
        writer.close()
        if upstream_writer is not None:
            upstream_writer.close()

async def main():
    server = await asyncio.start_server(handle, HOST, PORT, limit=16384)
    logging.info("Local-only relay listening on 127.0.0.1:18444")
    async with server:
        await server.serve_forever()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logging.info("Relay stopped")
