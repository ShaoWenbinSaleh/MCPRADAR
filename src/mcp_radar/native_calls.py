"""Locate direct AMD64 PE IAT calls inside table-declared functions, without execution."""
import struct
from itertools import islice

_IMPORTS = {"GetFileAttributesW":"file_metadata","ReadFile":"file_read","WriteFile":"file_write",
            "CreateProcessW":"process","connect":"network","socket":"network"}


def imported_calls(data, pe):
    status={"state":"partial","basis":"AMD64 PE RIP-relative indirect calls inside unwind ranges",
            "sites":[]}
    if pe.header.machine.name!="AMD64":
        return {**status,"state":"not_applicable"}
    try:
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    except (ImportError,OSError):
        return {**status,"state":"not_run","reason":"optional Capstone unavailable"}
    slots={e.iat_address:(lib.name,e.name) for lib in islice(pe.imports,128)
           for e in islice(lib.entries,512) if e.name in _IMPORTS}
    directory=next((d for d in pe.data_directories if d.type.name=="EXCEPTION_TABLE"),None)
    if not slots or directory is None or not directory.size:
        return status
    pos=pe.rva_to_offset(directory.rva)
    if pos+directory.size>len(data) or directory.size%12:
        return {**status,"reason":"invalid unwind directory"}
    decoder=Cs(CS_ARCH_X86,CS_MODE_64)
    budget=512*1024
    for i in range(min(directory.size//12,4096)):
        start,end,_=struct.unpack_from("<III",data,pos+i*12)
        if not 0<end-start<=4096:
            continue
        begin=pe.rva_to_offset(start)
        if begin+(end-start)>len(data) or pe.rva_to_offset(end-1)!=begin+(end-start)-1:
            continue
        budget-=end-start
        if budget<0 or len(status["sites"])>=128:
            status["reason"]="call-site analysis budget"
            break
        function=data[begin:begin+end-start]
        if b"\xff\x15" not in function:
            continue
        # Bound instruction decoding to a function with its own PE unwind record.
        for addr,size,mnemonic,_ in decoder.disasm_lite(function,start):
            offset=addr-start
            if mnemonic!="call" or size!=6 or function[offset:offset+2]!=b"\xff\x15":
                continue
            target=addr+size+struct.unpack_from("<i",function,offset+2)[0]
            if target in slots:
                lib,name=slots[target]
                status["sites"].append({"callee":name,"library":lib[:128],"capability":_IMPORTS[name],
                                        "functionRva":start,"instructionRva":addr,"memberOffset":begin+offset,
                                        "importSlotRva":target,"layer":"static"})
    return status
