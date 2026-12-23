# Checksum field finder

Locate a checksum field in binary records by comparing examples from a file writer. When several byte layouts fit, the tool suggests one more observation. Once the payload rule is resolved, it can emit a C99 function.

The [BZip2 example](examples/bzip2) shows how one observation distinguishes competing layouts. The [ZIP tests](check_probe_cli.py) cover stored and deflated members. The supported family is byte-wise affine checksums such as CRCs.

## Try the BZip2 example

Use Python 3.10 or newer. The finder uses the standard library. From the repository or [release](https://github.com/Bender1011001/checksum-field-finder/releases/tag/v0.1.0) root, run

```console
python find_record_crc.py examples/bzip2/training.jsonl examples/bzip2/validation.jsonl --width 32 --head 24 --tail 0 --probes examples/bzip2/pool.jsonl
```

The finder recommends inspecting four bytes at offset 10 in probe record 4. Supply the value observed from the original writer to generate C.

```console
python find_record_crc.py examples/bzip2/training.jsonl examples/bzip2/validation.jsonl --width 32 --head 24 --tail 0 --probes examples/bzip2/pool.jsonl --reveal 4 10 b50486f0 --emit-c recovered_bzip2.c
```

The function `record_crc(data, length)` takes the bytes covered by the learned rule. In this example the selected bytes are the original writer input. The fixture holds complete paired examples and the later observation selected by the probe. Rows in the probe interface are one-based and byte offsets are zero-based. Add `--json` to inspect candidate predictions and surviving groups.

## Supply your own examples

Each line of a training or validation file contains a JSON object. The `record` field is the complete record in hexadecimal. The optional `views` object supplies candidate sequences of covered bytes, for example the original and stored forms of a compressed member. The program also tries slices within the record. Supply the candidate checksum width in bits and the field search windows. A probe can mask bytes with `??` and can give an unavailable view the JSON value `null`.

The fitting needs enough diverse samples to determine a byte-update rule. Competing layouts can describe exactly the same bytes. An unresolved group or an observation that conflicts with the supplied candidates is reported. The caller supplies record boundaries, the checksum width to test, and any transformations used for named views.

## Verify

```console
python check_probe_cli.py
```

The checks generate real stored and deflated ZIP records, exercise ambiguous positions and concealed inputs, and compile the emitted C when a C compiler is available. The example records are generated test material. The project’s Python code is distributed under the [MIT license](LICENSE).
