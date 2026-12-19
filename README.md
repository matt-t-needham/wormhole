# wormhole

wormhole.bix.computer: drop files or paste text in any browser and it lands on
the HTPC, and the other way round. Everything is deleted 48 hours after it arrived.

- From a browser: drop files anywhere on the page, or paste text and Send.
- From the HTPC: put files or folders in `~/Downloads/wormhole`.
- Text from a shell: `./wormhole text "hello"`, `./wormhole list`, `./wormhole read <id>`.

Build with `docker build .` (runs the tests). See `CLAUDE.md` for how it works.
