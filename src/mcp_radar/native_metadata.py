"""Additional bounded, offline structural evidence from optional LIEF parsers."""

from itertools import islice


def _name(value):
    # Keep binary-controlled names inert and bounded in JSON and terminal output.
    if not isinstance(value, str):
        return "<non-text>"
    return "".join(c if c.isprintable() else "?" for c in value[:256])


def _pe_signature(lief, binary):
    directory = binary.cert_dir
    evidence = {
        "publisherTrust": "unavailable",
        "revocation": "unavailable",
        "basis": "embedded Authenticode and image digest; certificate time excluded",
    }
    if binary.header.sizeof_optional_header < 96 or directory is None:
        return {**evidence, "state": "unknown"}
    if not binary.has_signatures:
        state = "absent" if not directory.rva and not directory.size else "unknown"
        return {**evidence, "state": state}
    checks = lief.PE.Signature.VERIFICATION_CHECKS
    flags = lief.PE.Signature.VERIFICATION_FLAGS
    value = binary.verify_signature(checks.DEFAULT | checks.SKIP_CERT_TIME)
    if value == flags.OK:
        state = "integrity_verified"
    elif value & (
        flags.BAD_DIGEST
        | flags.BAD_SIGNATURE
        | flags.CORRUPTED_AUTH_DATA
        | flags.CORRUPTED_CONTENT_INFO
    ):
        state = "invalid"
    else:
        state = "unknown"
    return {**evidence, "state": state, "flags": value.name}


def inspect_native(data, fmt):
    try:
        import lief
    except (ImportError, OSError):
        return {"state": "not_run", "reason": "optional LIEF unavailable"}
    status = {"parser": "LIEF", "version": lief.__version__}
    if len(data) > 32 << 20:
        return {**status, "state": "partial", "reason": "LIEF input exceeds 32 MiB"}
    # Raw parser logs may contain attacker-controlled strings. This single-job
    # inspection worker only emits the structured fields selected below.
    previous_level = lief.logging.get_level()
    lief.logging.set_level(lief.logging.LEVEL.OFF)
    try:
        if fmt == "PE":
            cfg = lief.PE.ParserConfig()
            cfg.parse_rsrc = cfg.parse_reloc = cfg.parse_exceptions = (
                cfg.parse_exports
            ) = False
            cfg.parse_arm64x_binary = False
            binary = lief.PE.parse(data, cfg)
        elif fmt == "ELF":
            cfg = lief.ELF.ParserConfig()
            cfg.parse_relocations = cfg.parse_overlay = cfg.parse_symtab_symbols = (
                cfg.parse_symbol_versions
            ) = False
            binary = lief.ELF.parse(data, cfg)
        elif fmt == "Mach-O":
            # Keep FatBinary alive for as long as its borrowed first slice is used.
            fat = lief.MachO.parse(data, lief.MachO.ParserConfig.quick)
            binary = fat.at(0) if fat and len(fat) == 1 else None
        else:
            return {**status, "state": "not_run", "reason": "unsupported format"}
        if binary is None:
            return {
                **status,
                "state": "partial",
                "reason": "structural parser rejected image",
            }
        result = {
            **status,
            "state": "partial",
            "sections": [
                {"name": _name(s.name), "offset": s.offset, "size": s.size}
                for s in islice(binary.sections, 128)
            ],
        }
        if fmt == "ELF":
            result["libraries"] = [_name(n) for n in islice(binary.libraries, 128)]
            symbols = (
                sym.name for sym in islice(binary.dynamic_symbols, 4096) if sym.imported
            )
            for note in islice(binary.notes, 128):
                if (
                    note.type == lief.ELF.Note.TYPE.GNU_BUILD_ID
                    and 0 < len(note.description) <= 64
                ):
                    result["gnuBuildId"] = bytes(note.description).hex()
                    break
        elif fmt == "Mach-O":
            if binary.has_uuid:
                result["uuid"] = bytes(binary.uuid.uuid).hex()
            result["codeSignature"] = {
                "commandPresent": binary.has_code_signature,
                "notarization": "unavailable",
            }
            symbols = (s.name for s in binary.imported_symbols)
        else:
            from .native_calls import imported_calls

            result["importCalls"] = imported_calls(data,binary)
            result["debugRecordTypes"] = [
                record.type.name for record in islice(binary.debug, 128)
            ]
            result["embeddedSignature"] = _pe_signature(lief, binary)
            symbols = (
                entry.name
                for lib in islice(binary.imports, 128)
                for entry in islice(lib.entries, 512)
                if not entry.is_ordinal
            )
        result["importNames"] = [_name(symbol) for symbol in islice(symbols, 256)]
        return result
    except (
        AttributeError,
        IndexError,
        TypeError,
        ValueError,
        RuntimeError,
        UnicodeError,
    ):
        return {
            **status,
            "state": "partial",
            "reason": "LIEF metadata unavailable for this image",
        }
    finally:
        lief.logging.set_level(previous_level)
