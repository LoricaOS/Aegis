#!/usr/bin/env python3
"""Static regression guard for /dev/audio descriptor reference lifetime."""

from pathlib import Path

from c_source import function


source = (Path(__file__).resolve().parents[1] / "kernel/fs/dev_table.c").read_text()
ops = source.split("static const vfs_ops_t s_audio_ops", 1)[1].split("};", 1)[0]
assert ".dup     = audio_ref_fn" in ops

open_body = function(source, "dev_table_open")
assert "e->file == &s_audio_file" in open_body
assert "audio_ref_fn(out->priv)" in open_body

close_body = function(source, "audio_close_fn")
assert close_body.index("s_audio_refs--") < close_body.index("s_audio_refs != 0")
assert close_body.index("s_audio_refs != 0") < close_body.index("hda_audio_close()")
assert "spin_lock_irqsave(&s_audio_ref_lock)" in close_body
assert close_body.rindex("spin_unlock_irqrestore") > close_body.index("hda_audio_close()")

print("audio lifetime static checks: PASS")
