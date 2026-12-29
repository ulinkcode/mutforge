---
name: New Format Spec
about: Contribute a built-in FrameSpec to specs/ (great first PR!)
title: "spec: add <format_name>"
labels: ["good first issue", "spec"]
---

## Format
- **Name**: (e.g., `rtsp`, `sqlite_hdr`, `tflite`)
- **Category**: `ai_infra` | `automotive` | `network` | `files`
- **Reference Spec / RFC**:

## Acceptance Checklist
- [ ] File added at `specs/<category>/<name>.spec.json`
- [ ] Uses FrameSpec schema (`$schema` set to `../../docs/framespec.schema.json`)
- [ ] `mutforge spec check-all` passes
- [ ] Validated against at least 1 real or golden capture (`mutforge validate ... --sample-dir ...`)
