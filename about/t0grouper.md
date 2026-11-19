# Summary of `src/t0grouper.rs`

## Purpose

PackTopology grouping logic for selecting packet layouts from a `PackSchemeGroup`.

## Key Functions

- **`get_topol_for_group()`** — Select a concrete `PackTopology` from a group scheme given a tricky byte value and packet type group, computing the appropriate offsets for the selected member layout.
