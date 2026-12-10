# Faster pictures from gnoc's engine

## Plan

- Draw with a distilled speed-up LoRA by default: SDXL-Lightning 8-step (ByteDance, openrail++) on SDXL and
  LCM-LoRA (openrail++) on Stable Diffusion 1.5, at CFG 1 (one UNet pass a step instead of two). SDXL goes from 25
  double passes to 8 single ones. `GNOC_IMAGE_QUALITY=full` or `quality: "full"` keeps the old path.
- Windows with an NVIDIA card runs stable-diffusion.cpp's CUDA 12 build (with its CUDA runtime archive beside
  sd-cli.exe) instead of Vulkan. A card or driver the CUDA build cannot use leaves a marker and the next picture
  installs the Vulkan build. An installed Vulkan build is replaced once; a failed replacement keeps it.
- Unload idle chat models only when the card lacks room for the picture, so a card that holds both keeps the chat
  model warm. When it is still short (another program holds it), offload weights and tile the VAE from the first
  try instead of after a failed load.
- Every new sd-cli flag is checked against the installed build's `--help`; an older build without the
  `sgm_uniform` scheduler draws the full steps rather than a smeared picture.
- Tests in `scripts/test_gnoc_engine.py` (`FasterImages20261210`), with negative cases: LoRA download failure,
  old build, CUDA failure, missing CUDA runtime archive, a LoRA tag typed into the prompt.

## Security impact

Two new downloads, both from the publishers' own repositories and checked against the SHA-256 that Hugging Face or
GitHub lists: the LoRA file and, on Windows NVIDIA, the CUDA runtime archive from the stable-diffusion.cpp release
that provides sd-cli. A `<lora:...>` tag typed into a prompt is removed so a prompt cannot pick which file loads.

## Rollback

`GNOC_IMAGE_QUALITY=full` and `GNOC_IMAGE_BUILD=vulkan` restore the old steps and build without a code change.
Reverting the commit restores the old code; the LoRA file and CUDA build stay on disk until removed.
