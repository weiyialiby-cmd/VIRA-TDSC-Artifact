"""Original schemas, eligibility and exact aggregation for the three official sources."""
from collections import Counter, defaultdict
import csv
from datetime import datetime, timedelta
import datetime as dt
from decimal import Decimal, InvalidOperation
from fractions import Fraction
import math
import re
import xml.etree.ElementTree as ET

WORKERS = [f'{family}{i}' for family in ('AirAssure', 'OPC') for i in (1, 2, 3)]


def read_xml_rows(xml, shared_strings):
    """Decode only complete worksheet rows, rejecting invalid XML/cell references.

    A truncated final row is excluded and explicitly counted by the acquisition
    scope. Returns row dictionaries keyed by Excel column letters.
    """
    if b"<worksheet" not in xml or b"<sheetData" not in xml:
        raise ValueError("Not a worksheet sample")
    opening = re.search(rb"<worksheet\b[^>]*>", xml).group(0)
    namespaces = b" ".join(re.findall(rb'xmlns:[A-Za-z0-9_]+="[^"]*"', opening))
    rows = []
    for fragment in re.findall(rb"<row\b[^>]*>.*?</row>", xml, flags=re.S):
        # Excel's x14ac row attribute inherits its declaration from worksheet.
        element = ET.fromstring(b"<root " + namespaces + b">" + fragment + b"</root>")[0]
        row = {}
        for cell in element.findall("c"):
            address = cell.attrib["r"]
            match = re.fullmatch(r"([A-Z]+)([1-9][0-9]*)", address)
            if not match or match[1] in row:
                raise ValueError("Invalid or duplicated cell")
            value = cell.findtext("v")
            if cell.attrib.get("t") == "s" and value is not None:
                value = shared_strings[int(value)]
            row[match[1]] = value
        rows.append(row)
    if not rows:
        raise ValueError("No complete rows")
    return rows


def decode_epa_sheet(rows, sheet):
    """Map real Excel cells to named PM2.5 fields without using auxiliary signals.

    The two selected sensor families were chosen from dictionary units and
    physical device counts, not measured performance. Minute timestamps are
    decoded with at most 1ms Excel binary64 representation error.
    """
    prefixes = {"AirAssure": "AirAssure", "OPCPMF": "OPC"}
    if sheet not in prefixes:
        raise ValueError("Sheet not qualified as selected mass-concentration source")
    headers = rows[0]
    expected = {"timestamp", "TEMP", "RHAMB", "SoC"} | {
        f"{prefixes[sheet]}{i}" for i in (1, 2, 3)}
    if set(headers.values()) != expected or len(headers) != len(expected):
        raise ValueError("Unexpected raw worksheet schema")
    decoded = []
    for cells in rows[1:]:
        if set(cells) - set(headers):
            raise ValueError("Unexpected worksheet column")
        row = {name: cells.get(column) for column, name in headers.items()}
        seconds = Decimal(row["timestamp"]) * 86400
        rounded = seconds.to_integral_value()
        if abs(seconds - rounded) > Decimal(".001") or int(rounded) % 60:
            raise ValueError("Timestamp not a minute on the declared Excel clock")
        stamp = datetime(1899, 12, 30) + timedelta(seconds=int(rounded))
        decoded.append({"timestamp": stamp.isoformat(), "SoC": row["SoC"],
                        **{f"{prefixes[sheet]}{i}": row[f"{prefixes[sheet]}{i}"] for i in (1, 2, 3)}})
    return decoded


def parse_concentration(value, unit):
    """Return finite concentration as Decimal; reject signals, sentinels and negatives.

    No clipping, fitted correction, substitution or unit guessing is performed.
    """
    if unit != "ug/m3":
        raise ValueError("PM2.5 physical mass concentration ug/m3 required")
    if value is None or value == "":
        raise ValueError("Missing concentration")
    try:
        number = Decimal(str(value))
    except InvalidOperation as error:
        raise ValueError("Non-numeric concentration") from error
    if not number.is_finite() or number < 0:
        raise ValueError("Invalid negative/nonfinite concentration")
    return number


def round_positive(numerator, denominator):
    """Round a nonnegative rational half upwards using arbitrary precision integers."""
    if numerator<0 or denominator<=0: raise ValueError('Nonnegative rational required')
    return (2*numerator+denominator)//(2*denominator)


def validate_task_value(value):
    """Reject physical values outside the approved domain instead of clipping them."""
    value=Fraction(value)
    if not 0<=value<=1000: raise ValueError('Approved physical domain exceeded')
    return value


def encode_centigrid(value):
    """Convert a validated exact hourly mean to centigrid with half-up rounding."""
    value=validate_task_value(value)*100
    return round_positive(value.numerator,value.denominator)


def exclude_duplicate_labels(rows):
    """Exclude every duplicate copy and report three distinct duplicate counts."""
    counts=Counter(row['timestamp'] for row in rows)
    repeated={stamp:n for stamp,n in counts.items() if n>1}
    return ({row['timestamp']:row for row in rows if counts[row['timestamp']]==1},
            {'duplicate_labels':len(repeated),'extra_duplicate_rows':sum(n-1 for n in repeated.values()),
             'excluded_rows':sum(repeated.values()),'total_rows':len(rows)})


def reference_number(value):
    """Normalize a valid physical reference or mark an invalid reference as unavailable."""
    try: return Fraction(parse_concentration(value,'ug/m3'))
    except ValueError: return None


def pair_unique_records(left,right):
    """Pair unique time labels and reject conflicting SoC before any missing-value filtering."""
    paired=[]
    for stamp in sorted(set(left)&set(right)):
        a,b=left[stamp],right[stamp]
        if reference_number(a['SoC'])!=reference_number(b['SoC']):
            raise ValueError('Unique matched SoC conflict at '+stamp)
        paired.append((stamp,a,b))
    return paired


def make_hourly_inputs(rows,start,stop):
    """Build the full half-open hour axis using the exact same valid minutes for all fields."""
    grouped=defaultdict(list)
    for row in rows:
        stamp=datetime.fromisoformat(row['timestamp'])
        if start<=stamp<stop: grouped[stamp.replace(minute=0,second=0,microsecond=0)].append(row)
    hours=[]; stamp=start
    while stamp<stop:
        records=grouped[stamp]; count=len(records)
        if count>60: raise ValueError('Unexpected duplicate valid minutes')
        if count>=45:
            means=[sum((r['values'][i] for r in records),Fraction())/count for i in range(6)]
            reference=sum((r['reference'] for r in records),Fraction())/count
            for number in means+[reference]: validate_task_value(number)
            reports=[encode_centigrid(x) for x in means]
        else: means=None; reference=None; reports=[None]*6
        hours.append({'timestamp':stamp.isoformat(),'common_minutes':count,'reports':reports,
                      'raw_means':None if means is None else [str(x) for x in means],
                      'reference':None if reference is None else str(reference)})
        stamp+=timedelta(hours=1)
    return hours


def single_reference_calibration(hours,start,stop):
    """Freeze a separate Route-II empirical tolerance from calibration-only hourly residuals.

    Requires at least 199 valid hours. No exchangeability or 95% future coverage
    is asserted; the original independent-reference calibration is untouched.
    """
    residuals=[]; seen=set()
    for row in hours:
        stamp=datetime.fromisoformat(row['timestamp'])
        if not start<=stamp<stop or stamp in seen: raise ValueError('Calibration time isolation violation')
        seen.add(stamp)
        if row['reference'] is not None:
            residuals.append(max(abs(Fraction(x)-Fraction(row['reference'])) for x in row['raw_means']))
    count=len(residuals); rank=math.ceil(Fraction(19*(count+1),20))
    if count<199 or rank>count: raise ValueError('Insufficient calibration; no fallback')
    selected=sorted(residuals)[rank-1]
    return {'mode':'single_reference_restricted_feedback','count':count,'rank':rank,
            'selected_residual_ug_m3':str(selected),'tolerance_centigrid':math.ceil(selected*100),
            'start':start.isoformat(),'stop':stop.isoformat(),
            'interpretation':'conditional empirical calibration; no independent-reference or coverage claim'}


def merge_reference_copy(canonical, minute, value, latitude, longitude, device):
    """Unify exact numeric copies of one physical reference; missing copies add no observation.

    Mutates the canonical minute dictionary. Missing/nonfinite values stay absent;
    unknown coordinates, out-of-domain mass or disagreement raise ValueError.
    No averaging, interpolation or device-report substitution is performed.
    """
    if value.strip() in ('','NA','NaN','nan'):return
    try:mass=Decimal(value);lat=Decimal(latitude);lon=Decimal(longitude)
    except InvalidOperation as error:raise ValueError(f'Invalid reference/coordinates at {minute}, {device}') from error
    if not mass.is_finite() or not lat.is_finite() or not lon.is_finite():
        raise ValueError(f'Unqualified finite reference identity at {minute}, {device}')
    if not 0<=mass<=1000:raise ValueError(f'Reference range exceeded at {minute}, {device}: {value}')
    if minute in canonical:
        saved=canonical[minute]
        if (saved['value'],saved['latitude'],saved['longitude'])!=(mass,lat,lon):
            raise ValueError(f'Conflicting single-reference copies at minute {minute}: existing={saved}, incoming={(device,str(mass),str(lat),str(lon))}')
        if device not in saved['copies']:saved['copies'].append(device)
    else:canonical[minute]={'value':mass,'latitude':lat,'longitude':lon,'copies':[device]}


def merge_unique_reference_rows(canonical, rows, duplicates, device):
    """Merge only unique device/time copies, excluding all duplicate rows before reference unification.

    The normalized row stores report, flag, reference mass and coordinates.
    Mutates canonical; exact conflicts propagate from merge_reference_copy.
    """
    for minute,(_,record) in rows.items():
        if minute not in duplicates:
            merge_reference_copy(canonical,minute,*record[2:5],device)


def make_offline_hourly_inputs(reports, canonical, devices, origin, total_hours=1680):
    """Define offline hourly means on shared published labels, without claiming physical synchronization.

    Uses all six blank-flag finite reports and one canonical reference on exactly
    the same minute set, with >=45 minutes. Missing hours remain in the calendar.
    Returns rational means and half-up centigrid reports; no calibration or method
    is called. The trusted preprocessing output contains references, never a
    method-process input. Values outside the frozen [0,1000] domain are refused.
    """
    hours=[]
    for hour in range(total_hours):
        minutes=[m for m in range(hour*60,(hour+1)*60) if m in canonical
                 and all(reports[d].get(m,(False,))[0] for d in devices)]
        means=None;reference=None;encoded=[None]*6
        if len(minutes)>=45:
            means=[sum((Fraction(reports[d][m][1][0]) for m in minutes),Fraction())/len(minutes) for d in devices]
            reference=sum((Fraction(canonical[m]['value']) for m in minutes),Fraction())/len(minutes)
            if any(not 0<=x<=1000 for x in means+[reference]):raise ValueError('Offline hourly domain exceeded')
            encoded=[(2*x.numerator*100+x.denominator)//(2*x.denominator) for x in means]
        hours.append({'timestamp':(origin+timedelta(hours=hour)).isoformat(),'common_minutes':len(minutes),
            'reports':encoded,'raw_means':None if means is None else [str(x) for x in means],
            'reference':None if reference is None else str(reference)})
    return hours


def audit_result(report, reference, tolerance):
    """Grade EPA's admitted centigrid report with exact inclusive quarter-, half- and full-tolerance cuts.

    Preserve native ties-to-even report encoding and the recorded reference precision.
    At the calibrated 6.36 tolerance the integer endpoints are 159, 318 and 636
    hundredths. A finer decimal reference is retained without re-quantization.
    """
    if any(v is None or not math.isfinite(v) for v in (report, reference, tolerance)) or tolerance <= 0:
        raise ValueError('EPA audit requires a finite report and reference and a positive tolerance')
    report_units = round(100 * report)
    reference_units = Fraction(str(reference)) * 100
    tolerance_units = Fraction(str(tolerance)) * 100
    residual_units = abs(report_units - reference_units)
    ratio = residual_units / tolerance_units
    numerator, denominator = ratio.numerator, ratio.denominator
    category = 0 if 4*numerator <= denominator else 1 if 2*numerator <= denominator else 2 if numerator <= denominator else 3
    return dict(residual=float(residual_units / 100), ratio=float(ratio), category=category,
                bit=int(category < 3), grade=(1., .75, .5, 0.)[category])


def reference_allowed(value,qc,rule):
    """Apply the researcher-defined QC rule to finite references; return no verdict about official EPA validity."""
    if rule not in ['main','include_nodata']:raise ValueError('Unknown QC rule')
    try:finite=math.isfinite(float(value))
    except (ValueError,TypeError):return False
    return finite and qc.strip() in ([''] if rule=='main' else ['','NoData'])


def load_calendar_rows(publisher_csv):
    """Read designated columns only, retain every fixed UTC label and create explicit device and reference availability fields."""
    mapping={}
    with publisher_csv.open(encoding='utf-8-sig',newline='') as stream:
        for row in csv.DictReader(stream):
            stamp=dt.datetime.fromisoformat(row['DateTime'])
            if stamp in mapping:raise ValueError('Duplicate hourly label')
            mapping[stamp]=row
    start=dt.datetime(2019,8,2,tzinfo=dt.timezone.utc);rows=[]
    for t in range(3024):
        stamp=start+dt.timedelta(hours=t);original=mapping.get(stamp);reports=[];reasons=[]
        for i in [1,2,3]:
            raw='' if original is None else original[f'PM25_Value_AQY_0{i}'].strip()
            try:value=Fraction(raw);valid=0<=value<=1000
            except (ValueError,ZeroDivisionError):valid=False
            reports.append(raw if valid else None);reasons.append(None if valid else 'missing_nonfinite_or_outside_report_range')
        ref='' if original is None else original['PM25_Value_Ref'].strip()
        qc='' if original is None else original['PM25_QAQC_Code_Ref'].strip()
        rows.append(dict(timestamp=stamp.isoformat(),reports=reports,device_available=[r is not None for r in reports],
          device_missing_reasons=reasons,reference_text=ref,qc=qc,
          reference_available={rule:reference_allowed(ref,qc,rule) for rule in ['main','include_nodata']},source_row_present=original is not None))
    return rows


def calibrate_rows(rows,rule,split):
    """Compute exact calibration tau and audit-score mean reward from calibration rows only; no state is retained."""
    if split!='calibration':raise ValueError('Calibration input only')
    start='2019-08-02';stop='2019-08-30';seen=set();residuals=[]
    for row in rows:
        t=row['timestamp']
        if not start<=t<stop or t in seen:raise ValueError('Calibration/evaluation boundary violation')
        seen.add(t)
        if row['reference_available'][rule] and all(x is not None for x in row['reports']):
            reference=Fraction(row['reference_text'])
            residuals.append(max(abs(Fraction(x)-reference) for x in row['reports']))
    n=len(residuals);rank=math.ceil(Fraction(19*(n+1),20))
    if n<199 or rank>n:raise ValueError('Insufficient calibration; no fallback')
    chosen=sorted(residuals)[rank-1];tau_cents=math.ceil(chosen*100)
    if not tau_cents:raise ValueError('Zero calibration tolerance')
    tau=tau_cents/100;bins=[0]*4;quarters=success=0;by=[dict(valid=0,success=0,quarters=0) for _ in range(3)]
    for row in rows:
        if not row['reference_available'][rule]:continue
        for i,x in enumerate(row['reports']):
            if x is None:continue
            receipt=audit_result(float(Fraction(x)),float(Fraction(row['reference_text'])),tau)
            category,bit=receipt['category'],receipt['bit'];bins[category]+=1;by[i]['valid']+=1
            if bit:success+=1;quarters+=[4,3,2,0][category];by[i]['success']+=1;by[i]['quarters']+=[4,3,2,0][category]
    if not success:raise ValueError('No calibration successes')
    return dict(common_hours=n,rank=rank,selected_exact_residual=str(chosen),tau_cents=tau_cents,tau=tau,
      c=quarters/(4*success),success_count=success,grade_quarters=quarters,bins=bins,by_identity=by)
