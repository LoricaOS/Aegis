# Lyra, long projects and the RTX 5070

Production background for *Leave the Light On*. These are engineering questions, separate from the release copy. This review used the earlier Fishbowl logs. It ran no new workloads on the machine.

## What scales

LFG gives a lead agent and each worker a separate history. As you described it, the lead evaluates each result as it arrives and can then discard the corresponding tool transcript. This lets a team cover more distinct material while the lead keeps room to make decisions. A fact held only by one worker needs to reach the lead or another worker before they can use it.

Four workers with 262,144 tokens each would together hold 1,048,576 token positions, plus the lead's own context. That sum includes duplicate material and tool output. None of the workers can attend to that entire sum in one forward pass. Keeping the transcript short at the application layer and recovering memory in the inference engine are separate operations.

## Why the cache matters

In a saved Fishbowl run with Basalt 0.9.0, NVFP4 KV and a 524,288 context setting, the runtime initially backed 4,096 cells per session. It shared 3.53 GiB of future KV capacity with 2,143 out of 4,511 expert slots. See the paired local logs [b2.log](/Users/dylan/Developer/loricaos/.delta/worktrees/smznzhpvj3ez/LoricaOS/build/qa-transformer-gpu/qwen4/b2.log#L1) and [b2.err](/Users/dylan/Developer/loricaos/.delta/worktrees/smznzhpvj3ez/LoricaOS/build/qa-transformer-gpu/qwen4/b2.err#L29). The allocation explains why a longer context could reduce GPU expert residency. It doesn't establish what caused the reported slowdown.

[The KVBits paper](https://arxiv.org/html/2612.40502v1) describes training a codec for the keys and values across layers, then attending to the resulting code directly. At 2 KB per token it reports 64–72× smaller raw caches and 98.8–99.3% of the BF16 reference score on eight LongBench tasks on Qwen3-4B and Llama-3.1-8B-Instruct. The authors flag the training horizon, larger models and reasoning traces as open issues in section 6. [The released codecs](https://github.com/hashgrid-labs/kvbits) give a starting point for checking the method.

[Qwen4-35B-A3B](https://huggingface.co/Qwen/Qwen4-35B-A3B) interleaves 30 recurrent layers and 10 sparse attention layers. Our current [Aegis attention interface](../../docs/nvidia-compute.md) uses 2 K/V heads of 256 components each. Ten layers × two tensors × two heads × 256 × two bytes gives 20 KiB per position of raw FP16 K/V if retained. At 262,144 positions this would take 5 GiB per worker. A hypothetical 2 KiB code would take 512 MiB, a 10× difference for this component. Excluded are the indexer, model weights, draft model, recurrent state, codec and temporary allocations. Basalt already uses compressed KV. The hypothetical calculation can't predict savings over NVFP4. The native test runner still sets a 512-position context and the GPU path accepts up to 512 active rows per query.

## A useful Linux experiment

1. Replay the same long project with one, three and four workers. Keep the lead active. Compare 64K, 128K and 256K actual populated tokens per worker as capacity allows. Record backend limits, active sessions and queued work.
2. Compare each worker finishing together versus staggered handoffs. At every review record retained prompt tokens, backed KV bytes and free cells before and after releasing that worker. Check how many input tokens the next lead turn must reprocess.
3. Track lead time to first token, longest gap between lead tokens, per-worker progress, total project time, GPU-resident expert slots and expert transfers. A scheduling delay, a cache refill and a host-memory spill call for different fixes.
4. Compare any new codec against the same model with the current NVFP4 setup. Repeat exact identifier recall near the start and end, tool argument checks, cross-file edits and executable tests. Keep KVBits out of performance claims until these runs show both lower memory use and preserved task quality at the target lengths.

A useful Lyra milestone would be finishing four substantial local jobs while the lead still answers the person at the keyboard promptly. Aggregate throughput on its own can hide a stalled lead.
