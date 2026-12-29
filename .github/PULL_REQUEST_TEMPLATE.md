## Summary

- What changed and why?

## Verification

- [ ] `clang-format --dry-run --Werror` passes
- [ ] Unit tests pass (`ctest --output-on-failure` under Clang ASan+UBSan and GCC Release)
- [ ] `mutforge spec check-all` and `tests/test_schema_parity.py` pass (if touching specs/schema)
- [ ] No unredacted local paths, temporary files, or unverified benchmark numbers

## Checklist

- [ ] Zero new third-party dependencies
- [ ] Docs/README updated if CLI flags or specs changed
