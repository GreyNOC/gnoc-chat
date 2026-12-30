# First reply: a shorter wait before the first word

- `gnoc_engine.py` remembers the GPU split llama.cpp worked out for a model (about 5 s of every load) and gives it back
  on the next load. Checked against the free GPU memory before and the real placement after; any failure loads as before.
- A model kept in memory for good is written down, and the engine loads it again as soon as it starts, an update's
  restart included. The greeting prompt is read ahead, so "hello" finds it read.
- The lead on this computer stays in memory between chats, unless `GNOC_KEEP_ALIVE` or `GNOC_CLOSE_LINGER` is set.
- A greeting is shown from its first word: the check for reasoning written as an answer held back the whole first line.
- While a model loads, the status line says the stage and the time left, from llama-server's own log.
