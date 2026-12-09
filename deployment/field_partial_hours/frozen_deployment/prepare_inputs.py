"""Prepare the frozen three-site numerical inputs from publisher files supplied locally."""

import argparse
from collections import Counter
import csv
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from native import raw_schema as schema
from native.data import MANIFEST, verify_prepared_value


class VerifiedZipMember(io.RawIOBase):
    """Stream a selected ZIP member and bind the processing input to its frozen SHA-256."""

    def __init__(self, archive, expected):
        """Open only the expected member with its recorded uncompressed size."""
        self.reader = None
        self.expected = expected
        info = archive.getinfo(expected['name'])
        if info.file_size != expected['uncompressed_bytes']:
            raise ValueError(f"Source member size mismatch: {expected['name']}")
        self.reader = archive.open(info)
        self.digest = hashlib.sha256()
        self.total = 0

    def readable(self):
        """Expose a read-only stream suitable for bounded buffering."""
        return True

    def readinto(self, buffer):
        """Read one bounded chunk, updating the uncompressed hash and byte count."""
        count = self.reader.readinto(buffer)
        self.digest.update(memoryview(buffer)[:count])
        self.total += count
        if self.total > self.expected['uncompressed_bytes']:
            raise ValueError(f"Source member exceeds its recorded size: {self.expected['name']}")
        return count

    def verify(self):
        """Refuse an incomplete read or a digest mismatch before committing any output."""
        if (self.total != self.expected['uncompressed_bytes']
                or self.digest.hexdigest() != self.expected['sha256']):
            raise ValueError(f"Source member SHA-256 mismatch: {self.expected['name']}")

    def close(self):
        """Release the ZIP member when the wrapper is closed."""
        if self.reader is not None:
            self.reader.close()
        super().close()


def senseur_member_records(stream, device, origin, stop):
    """Apply the original UTC, blank-flag and duplicate rules to one Antwerp device."""
    values, duplicates, coordinates = {}, Counter(), set()
    previous = None
    columns = {'date', 'Location.ID', 'OPCN3PM25_flag', 'OPCN3PM25', 'Ref.PM2.5', 'Ref.Lat', 'Ref.Long'}
    reader = csv.DictReader(stream)
    if not reader.fieldnames or not columns <= set(reader.fieldnames):
        raise ValueError(f'Missing approved source columns: {device}')
    for row in reader:
        if None in row or any(value is None for value in row.values()):
            raise ValueError(f'CSV width conflict: {device}')
        label = row['date']
        if not label.endswith('Z'):
            raise ValueError(f'Unexpected source clock: {device}')
        stamp = datetime.fromisoformat(label)
        if previous is not None and stamp < previous:
            raise ValueError(f'Reverse time order: {device}')
        previous = stamp
        if not origin <= stamp < stop:
            continue
        if stamp.second or stamp.microsecond:
            raise ValueError(f'Expected a minute label: {device}')
        if row['Location.ID'] != 'ANT_REF_R801':
            raise ValueError(f'Unexpected site ID: {device}')
        minute = int((stamp - origin).total_seconds() // 60)
        flag, report_text = row['OPCN3PM25_flag'], row['OPCN3PM25'].strip()
        try:
            number = Decimal('NaN' if report_text in ('', 'NA', 'NaN', 'nan') else report_text)
        except InvalidOperation as error:
            raise ValueError(f'Malformed concentration: {device}') from error
        finite = number.is_finite()
        valid = finite and flag == ''
        if valid and not 0 <= number <= 1000:
            raise ValueError(f'Unflagged report range exceeded: {device}')
        normalized = (str(number) if finite else '', flag, row['Ref.PM2.5'], row['Ref.Lat'], row['Ref.Long'])
        if minute in values:
            if values[minute][1] != normalized:
                raise ValueError(f'Conflicting duplicate record: {device}')
            duplicates[minute] += 1
        else:
            values[minute] = (valid, normalized)
        if row['Ref.PM2.5'].strip() not in ('', 'NA', 'NaN', 'nan'):
            coordinates.add((row['Ref.Lat'], row['Ref.Long']))
    for minute in duplicates:
        values[minute] = (False, values[minute][1])
    if len(coordinates) > 1:
        raise ValueError(f'Changing reference location: {device}')
    return values, duplicates


def prepare_senseur(raw_dir):
    """Build 1,680 clock hours from common valid minutes and one deduplicated reference."""
    source = MANIFEST['sources']['senseurcity']
    origin = datetime(2020, 4, 6, tzinfo=timezone.utc)
    calibration_stop = origin + timedelta(hours=672)
    stop = origin + timedelta(hours=1680)
    reports, canonical = {}, {}
    with ZipFile(raw_dir / source['archive']) as archive:
        for expected in source['members']:
            device = expected['device']
            member = VerifiedZipMember(archive, expected)
            with io.TextIOWrapper(io.BufferedReader(member), encoding='utf-8-sig', newline='') as text:
                values, duplicates = senseur_member_records(text, device, origin, stop)
                member.verify()
            schema.merge_unique_reference_rows(canonical, values, duplicates, device)
            reports[device] = values
    hours = schema.make_offline_hourly_inputs(reports, canonical, list(reports), origin)
    return {'offline_hourly_inputs.json': hours,
            'calibration.json': schema.single_reference_calibration(hours[:672], origin, calibration_stop)}


def read_verified(archive, entry):
    """Read a bounded selected workbook member and verify its content before parsing it."""
    with VerifiedZipMember(archive, entry) as stream:
        result = stream.read()
        stream.verify()
    return result


def cairsense_hour_quality(hours, worksheets):
    """Reconstruct the first applicable exclusion reason for each CAIRSENSE evaluation hour."""
    first, last = hours[0]['timestamp'], hours[-1]['timestamp'][:13] + ':59:00'
    left, right = worksheets['AirAssure'], worksheets['OPCPMF']
    by_hour = {hour['timestamp']: dict(reference=0, paired_reference=0, joint=0, device=[0]*6)
               for hour in hours}
    for stamp in sorted(left.keys() | right.keys()):
        if not first <= stamp <= last:
            continue
        a, b = left.get(stamp), right.get(stamp)
        av = schema.reference_number(a['SoC']) if a is not None else None
        bv = schema.reference_number(b['SoC']) if b is not None else None
        if a is not None and b is not None and av != bv:
            raise ValueError(f'Conflicting duplicate reference labels: {stamp}')
        if av is None and bv is None:
            continue
        data = by_hour[stamp[:13] + ':00:00']
        data['reference'] += 1
        data['paired_reference'] += int(a is not None and b is not None)
        valid = []
        for index, device in enumerate(schema.WORKERS):
            sheet = a if index < 3 else b
            eligible = sheet is not None and schema.reference_number(sheet[device]) is not None
            valid.append(eligible)
            data['device'][index] += int(eligible)
        data['joint'] += int(all(valid))
    rows = []
    for index, original in enumerate(hours):
        data = by_hour[original['timestamp']]
        count = sum(n >= 45 for n in data['device'])
        scored = original['reference'] is not None
        if (data['joint'], data['joint'] >= 45) != (original['common_minutes'], scored):
            raise ValueError(f"Native hour eligibility mismatch: {original['timestamp']}")
        if scored:
            cause = 'scored'
        elif data['reference'] == 0:
            cause = 'no_reference_minutes'
        elif data['reference'] < 45:
            cause = 'reference_1_44'
        elif count < 2:
            cause = 'fewer_than_two'
        elif count == 2:
            cause = 'exactly_two'
        elif count < 6:
            cause = 'three_to_five'
        else:
            cause = 'six_without_overlap'
        rows.append(dict(evaluation_hour=index, timestamp=original['timestamp'], reason=cause,
                         reference_valid_minutes=data['reference'],
                         reference_minutes_with_both_sheets=data['paired_reference'],
                         joint_valid_minutes=data['joint'], individually_eligible_devices=count,
                         table3_report_count=sum(v is not None for v in original['reports']),
                         table3_reference_available=int(scored),
                         **{f'{device}_reference_paired_minutes': n for device, n in zip(schema.WORKERS, data['device'])}))
    return rows


def prepare_cairsense(raw_dir):
    """Read the two frozen device sheets with their shared physical reference on publisher time."""
    source = MANIFEST['sources']['cairsense']
    worksheets = {}
    with ZipFile(raw_dir / source['archive']) as archive:
        shared = read_verified(archive, source['members'][0])
        strings = [''.join(element.itertext()) for element in ET.fromstring(shared)]
        for entry in source['members'][1:]:
            xml = read_verified(archive, entry)
            sheet = entry['worksheet']
            rows = schema.decode_epa_sheet(schema.read_xml_rows(xml, strings), sheet)
            del xml
            worksheets[sheet], _ = schema.exclude_duplicate_labels(rows)
    valid = []
    for stamp, a, b in schema.pair_unique_records(worksheets['AirAssure'], worksheets['OPCPMF']):
        values = [schema.reference_number(a[device] if index < 3 else b[device])
                  for index, device in enumerate(schema.WORKERS)]
        reference = schema.reference_number(a['SoC'])
        if reference is not None and all(value is not None for value in values):
            valid.append(dict(timestamp=stamp, values=values, reference=reference))
    calibration_start, calibration_stop = map(datetime.fromisoformat, ('2015-09-14', '2015-10-12'))
    evaluation_start, evaluation_stop = map(datetime.fromisoformat, ('2015-10-19', '2016-02-22'))
    calibration_hours = schema.make_hourly_inputs(valid, calibration_start, calibration_stop)
    evaluation_hours = schema.make_hourly_inputs(valid, evaluation_start, evaluation_stop)
    return {'hourly_inputs.json': evaluation_hours,
            'calibration_hours.json': calibration_hours,
            'calibration.json': schema.single_reference_calibration(calibration_hours, calibration_start, calibration_stop),
            'hour_quality.json': cairsense_hour_quality(evaluation_hours, worksheets)}


def prepare_epa(raw_dir):
    """Verify the official EPA NC hourly CSV and reconstruct the two frozen reference masks."""
    source = MANIFEST['sources']['epa_nc']
    csv_path = raw_dir / source['file']
    if csv_path.stat().st_size != source['bytes']:
        raise ValueError(f'Publisher file size mismatch: {csv_path.name}')
    with csv_path.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != source['sha256']:
            raise ValueError(f'Publisher file SHA-256 mismatch: {csv_path.name}')
    rows = schema.load_calendar_rows(csv_path)
    counts = {}
    for split, lo, hi in [('calibration', 0, 672), ('warmup', 672, 1008), ('evaluation', 1008, 3024)]:
        block = rows[lo:hi]
        counts[split] = dict(blank_finite=sum(r['reference_available']['main'] for r in block),
                             nodata_finite=sum(r['reference_available']['include_nodata'] and r['qc'] == 'NoData'
                                               for r in block))
    # The published Hold replay uses the tolerance, not the legacy graded-reward prior.
    calibration_fields = ('common_hours', 'rank', 'selected_exact_residual', 'tau_cents', 'tau')
    calibration = {rule: {key: value for key, value in schema.calibrate_rows(rows[:672], rule, 'calibration').items()
                          if key in calibration_fields}
                   for rule in ('main', 'include_nodata')}
    return {'publisher_hours.json': dict(rows=rows, calibration=calibration, reference_counts=counts)}


def write_site(prepared_dir, site, inputs):
    """Validate a complete site and install its new directory, preserving existing outputs."""
    destination = prepared_dir / site
    if destination.exists():
        raise FileExistsError(f'Prepared site already exists: {site}')
    for name, value in inputs.items():
        verify_prepared_value(f'{site}/{name}', value)
    with TemporaryDirectory(prefix=f'.{site}-', dir=prepared_dir) as scratch:
        stage = Path(scratch) / site
        stage.mkdir()
        for name, value in inputs.items():
            (stage / name).write_text(json.dumps(value, ensure_ascii=False, allow_nan=False) + '\n', encoding='utf-8')
        stage.rename(destination)


def main():
    """Read only operator-supplied files and write hash-verified private prepared inputs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw-dir', type=Path, required=True)
    parser.add_argument('--prepared-dir', type=Path, required=True)
    pipelines = {'senseurcity': prepare_senseur, 'cairsense': prepare_cairsense, 'epa_nc': prepare_epa}
    parser.add_argument('--site', choices=('all', *pipelines), default='all')
    args = parser.parse_args()
    args.prepared_dir.mkdir(parents=True, exist_ok=True)
    for site, prepare in pipelines.items():
        if args.site not in ('all', site):
            continue
        if (args.prepared_dir / site).exists():
            parser.error(f'Prepared site {site} already exists. Use a new destination.')
        write_site(args.prepared_dir, site, prepare(args.raw_dir))
        print(f'{site}: publisher source and prepared-input SHA-256 checks passed', flush=True)


if __name__ == '__main__':
    main()
