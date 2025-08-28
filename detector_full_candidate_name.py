#!/usr/bin/env python3
"""
File: detector_full_candidate_name.py
Usage: python3 detector_full_candidate_name.py iscp_pii_dataset_-_Sheet1.csv
Produces: redacted_output_candidate_full_name.csv

This script implements a hybrid PII detector+redactor per the ISCP 2025 SOC challenge.
Principles:
 - Standalone PII (A) detected via regexes (phone, aadhar, passport, upi)
 - Combinational PII (B) collected per-record (name, email, address, device/ip)
 - If >=2 B-items present in same record -> mark record as PII and redact those items
 - Masking is deterministic and reversible only by pattern (not reversible to original)
 - Input CSV expected columns: record_id, Data_json
"""

import sys
import csv
import json
import re
from typing import Tuple, Dict, Any

# Regex patterns
PHONE_RE = re.compile(r"(?<!\d)(?:\+91[-\s]?)?(\d{10})(?!\d)")
AADHAR_RE = re.compile(r"(?<!\d)(\d{4})\s?(\d{4})\s?(\d{4})(?!\d)")
PASSPORT_RE = re.compile(r"\b([A-PR-WYa-pr-wy][0-9]{7})\b")
EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
UPI_RE = re.compile(r"\b[\w.\-]{2,}@[a-zA-Z]{2,}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PINCODE_RE = re.compile(r"\b\d{6}\b")  # Indian 6-digit pin

# Helper masking functions

def mask_phone(ph: str) -> str:
    digits = re.sub(r"\D", "", ph)
    if len(digits) < 10:
        return "[REDACTED_PII]"
    return f"{digits[:2]}{'X'*6}{digits[-2:]}"

def mask_aadhar(m: re.Match) -> str:
    return f"XXXX XXXX {m.group(3)}"

def mask_passport(p: str) -> str:
    return p[0] + 'X'*(len(p)-3) + p[-2:]

def mask_email(e: str) -> str:
    try:
        local, domain = e.split('@', 1)
    except Exception:
        return '[REDACTED_PII]'
    if len(local) <= 2:
        mlocal = local[0] + 'X'
    else:
        mlocal = local[:2] + 'X'*(len(local)-2)
    return mlocal + '@' + domain

def mask_upi(u: str) -> str:
    try:
        user, bank = u.split('@',1)
    except Exception:
        return '[REDACTED_PII]'
    if len(user) <= 2:
        musr = user[0] + 'X'
    else:
        musr = user[:2] + 'X'*(len(user)-2)
    return musr + '@' + bank

def mask_ip(ip: str) -> str:
    parts = ip.split('.')
    if len(parts) != 4:
        return '[REDACTED_PII]'
    return '.'.join(parts[:2] + ['X','X'])

def mask_name(fullname: str) -> str:
    parts = fullname.strip().split()
    if len(parts) < 2:
        return fullname
    def mpart(s):
        return s[0] + 'X'*(max(1, len(s)-1))
    return ' '.join(mpart(p) for p in parts)

def mask_address(addr: str) -> str:
    return '[REDACTED_ADDRESS]'

# Detection functions

def detect_standalone_a(record: Dict[str, Any]) -> Tuple[bool, Dict[str, Any], Dict[str, Any]]:
    flags = {}
    redactions = {}
    for key in ('phone','contact'):
        v = record.get(key)
        if isinstance(v, str):
            m = PHONE_RE.search(v)
            if m:
                flags['phone'] = True
                redactions[key] = mask_phone(m.group(1))
    v = record.get('aadhar')
    if isinstance(v, str):
        m = AADHAR_RE.search(v)
        if m:
            flags['aadhar'] = True
            redactions['aadhar'] = mask_aadhar(m)
    v = record.get('passport')
    if isinstance(v, str):
        m = PASSPORT_RE.search(v)
        if m:
            flags['passport'] = True
            redactions['passport'] = mask_passport(m.group(1))
    v = record.get('upi_id')
    if isinstance(v, str):
        m = UPI_RE.search(v)
        if m:
            flags['upi'] = True
            redactions['upi_id'] = mask_upi(m.group(0))
    return (bool(flags), redactions, flags)

def detect_combinational_b(record: Dict[str, Any]) -> Tuple[Dict[str, bool], Dict[str,str]]:
    flags = {}
    redactions = {}
    name = record.get('name')
    if isinstance(name, str) and len(name.strip().split()) >= 2:
        flags['name'] = True
        redactions['name'] = mask_name(name)
    email = record.get('email')
    if isinstance(email, str) and EMAIL_RE.search(email):
        flags['email'] = True
        redactions['email'] = mask_email(email)
    address = record.get('address')
    city = record.get('city')
    pin = record.get('pin_code') or record.get('pincode') or record.get('pin')
    addr_flag = False
    if isinstance(address, str) and address.strip():
        if PINCODE_RE.search(address) or (city and PINCODE_RE.search(str(pin) if pin else '')):
            addr_flag = True
        else:
            if any(w in address.lower() for w in ('street','st','road','rd','lane','apt','block','building','sector')):
                addr_flag = True
    if addr_flag:
        flags['address'] = True
        redactions['address'] = '[REDACTED_ADDRESS]'
    ip = record.get('ip_address') or record.get('device_id')
    if isinstance(ip, str):
        if IP_RE.search(ip) or len(ip) > 8 and any(c.isalpha() for c in ip):
            flags['device'] = True
            redactions['ip_address' if 'ip_address' in record else 'device_id'] = mask_ip(ip) if IP_RE.search(ip) else '[REDACTED_PII]'
    return flags, redactions

def redact_record(record: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    a_present, a_redactions, a_flags = detect_standalone_a(record)
    b_flags, b_redactions = detect_combinational_b(record)
    b_count = sum(1 for _ in b_flags)
    is_pii = a_present or (b_count >= 2)
    redacted = dict(record)
    if a_present:
        redacted.update(a_redactions)
    if is_pii and b_count >= 1:
        redacted.update(b_redactions)
    for k, v in list(redacted.items()):
        if isinstance(v, str):
            m = PHONE_RE.search(v)
            if m:
                redacted[k] = PHONE_RE.sub(lambda mm: mask_phone(mm.group(1)), v)
            m = AADHAR_RE.search(v)
            if m:
                redacted[k] = AADHAR_RE.sub(lambda mm: mask_aadhar(mm), redacted[k])
            m = PASSPORT_RE.search(v)
            if m:
                redacted[k] = PASSPORT_RE.sub(lambda mm: mask_passport(mm.group(1)), redacted[k])
            m = UPI_RE.search(v)
            if m:
                redacted[k] = UPI_RE.sub(lambda mm: mask_upi(mm.group(0)), redacted[k])
            m = EMAIL_RE.search(v)
            if m and is_pii:
                redacted[k] = EMAIL_RE.sub(lambda mm: mask_email(mm.group(0)), redacted[k])
    return redacted, bool(is_pii)

def process_csv(infile: str, outfile: str) -> None:
    with open(infile, newline='', encoding='utf-8') as infp, open(outfile, 'w', newline='', encoding='utf-8') as outfp:
        reader = csv.DictReader(infp)
        fieldnames = ['record_id','redacted_data_json','is_pii']
        writer = csv.DictWriter(outfp, fieldnames=fieldnames)
        writer.writeheader()
        for row in reader:
            rid = row.get('record_id')
            data_json = row.get('Data_json') or row.get('data_json') or row.get('data')
            if not data_json:
                writer.writerow({'record_id': rid, 'redacted_data_json': json.dumps({}), 'is_pii': False})
                continue
            try:
                data = json.loads(data_json)
            except Exception:
                try:
                    data = json.loads(data_json.replace("'","\""))
                except Exception:
                    data = {"raw": data_json}
            redacted, is_pii = redact_record(data)
            writer.writerow({'record_id': rid, 'redacted_data_json': json.dumps(redacted, ensure_ascii=False), 'is_pii': str(is_pii)})

if __name__ == '__main__':
    infile = 'iscp_pii_dataset_-_Sheet1.csv'
    outfile = 'redacted_output_candidate_full_name.csv'
    process_csv(infile, outfile)
    print(f'Wrote {outfile}')

