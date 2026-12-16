#!/usr/bin/env python3
import csv
import pathlib
import re
import subprocess
from datetime import datetime

CSV_DIR = pathlib.Path('/home/adib/docker/tsr/csvData')
MD_FILE = CSV_DIR / 'CM-F30 Product Traceability Log - Traceability Log (MD).csv'
NON_MD_FILE = CSV_DIR / 'CM-F30 Product Traceability Log - Traceability Log (Non-MD).csv'

DATE_FORMATS = [
    '%d-%b-%Y', '%d-%b-%y',
    '%d %b %Y', '%d %b %y',
    '%d-%B-%Y', '%d-%B-%y',
    '%d %B %Y', '%d %B %y',
    '%d/%m/%Y', '%Y-%m-%d', '%d-%m-%Y', '%d.%m.%Y',
    '%b-%Y', '%B-%Y',
]

STATUS_MAP = {
    'sold': 'Sold',
    'stock': 'Stock',
    'loan': 'On Loan',
    'on loan': 'On Loan',
    'demo unit': 'Demo unit',
}


def parse_date(val: str):
    s = val.strip()
    if not s or s.lower() == 'n/a':
        return None
    s = re.sub(r'\bSept\b', 'Sep', s, flags=re.IGNORECASE)
    for fmt in DATE_FORMATS:
        try:
            return datetime.strptime(s, fmt).date().isoformat()
        except ValueError:
            pass
    raise ValueError(f'Unparsed date: {val!r}')


def sql_str(val):
    if val is None or val == '':
        return 'NULL'
    return "'" + str(val).replace("'", "''") + "'"


def sql_num(val):
    s = val.strip() if val else ''
    if not s:
        return 'NULL'
    return str(float(s)) if '.' in s else str(int(s))


def load_rows(path: pathlib.Path):
    with path.open(newline='', encoding='utf-8-sig') as f:
        rows = list(csv.reader(f))
    headers = rows[1]
    body = [r for r in rows[2:] if any(c.strip() for c in r)]
    return headers, body


def get_col(row, headers, name):
    if name not in headers:
        return ''
    idx = headers.index(name)
    return row[idx].strip() if idx < len(row) else ''


def main():
    md_h, md_rows = load_rows(MD_FILE)
    non_h, non_rows = load_rows(NON_MD_FILE)

    seen_md_sns = set()
    records = []

    for r in md_rows:
        sn = get_col(r, md_h, 'Serial Number S/N#')
        if sn:
            seen_md_sns.add(sn)
        records.append((True, md_h, r))

    skipped_overlaps = 0
    for r in non_rows:
        sn = get_col(r, non_h, 'Serial Number S/N#')
        if sn and sn in seen_md_sns:
            skipped_overlaps += 1
            continue
        records.append((False, non_h, r))

    sql_lines = ['BEGIN;']

    for is_md, h, r in records:
        brand = get_col(r, h, 'Brand')
        model = get_col(r, h, 'Product Name')
        item_code = get_col(r, h, 'Item Code')
        loc = get_col(r, h, 'Location / Customer')
        raw_status = get_col(r, h, 'Status')
        mapped_status = STATUS_MAP.get(raw_status.lower()) if raw_status else None

        if brand:
            sql_lines.append(
                f"INSERT INTO brands (name) VALUES ({sql_str(brand)}) ON CONFLICT (name) DO NOTHING;"
            )
            if model:
                sql_lines.append(
                    "INSERT INTO product_models (brand_id, model_name, item_code) "
                    f"VALUES ((SELECT id FROM brands WHERE name = {sql_str(brand)}), {sql_str(model)}, {sql_str(item_code or None)}) "
                    "ON CONFLICT (brand_id, model_name, item_code) DO NOTHING;"
                )

        if loc:
            sql_lines.append(
                f"INSERT INTO locations_customers (name) VALUES ({sql_str(loc)}) ON CONFLICT (name) DO NOTHING;"
            )

        pm_expr = (
            f"(SELECT pm.id FROM product_models pm JOIN brands b ON b.id = pm.brand_id "
            f"WHERE b.name = {sql_str(brand)} AND pm.model_name = {sql_str(model)} "
            f"AND pm.item_code IS NOT DISTINCT FROM {sql_str(item_code or None)} LIMIT 1)"
            if (brand and model) else 'NULL'
        )
        status_expr = f"(SELECT id FROM statuses WHERE name = {sql_str(mapped_status)})" if mapped_status else 'NULL'
        loc_expr = f"(SELECT id FROM locations_customers WHERE name = {sql_str(loc)})" if loc else 'NULL'

        no_val = get_col(r, h, 'No.')
        source_row_no = int(no_val) if no_val.isdigit() else None

        sql_lines.append(
            "INSERT INTO traceability_logs ("
            "is_md, source_row_no, product_model_id, status_id, location_customer_id, "
            "supplier_invoice_no, date_purchased, our_invoice_no, our_do_no, date_delivered, "
            "serial_number, lot_batch_no, qty, remarks, "
            "date_installed_tnc, last_service_date, next_ppm_date"
            ") VALUES ("
            f"{'TRUE' if is_md else 'FALSE'}, "
            f"{source_row_no if source_row_no is not None else 'NULL'}, "
            f"{pm_expr}, {status_expr}, {loc_expr}, "
            f"{sql_str(get_col(r, h, 'Supplier Invoice No.') or None)}, "
            f"{sql_str(parse_date(get_col(r, h, 'Date Purchased')))}, "
            f"{sql_str(get_col(r, h, 'Our Invoice No.') or None)}, "
            f"{sql_str(get_col(r, h, 'Our DO No.') or None)}, "
            f"{sql_str(parse_date(get_col(r, h, 'Date Delivered') or get_col(r, h, 'Date Sold')))}, "
            f"{sql_str(get_col(r, h, 'Serial Number S/N#') or None)}, "
            f"{sql_str(get_col(r, h, 'Lot No. / Batch No.') or None)}, "
            f"{sql_num(get_col(r, h, 'Qty'))}, "
            f"{sql_str(get_col(r, h, 'Remarks') or None)}, "
            f"{sql_str(parse_date(get_col(r, h, 'Date Installed TnC')))}, "
            f"{sql_str(parse_date(get_col(r, h, 'Last Service Date')))}, "
            f"{sql_str(parse_date(get_col(r, h, 'Next PPM Date')))}"
            ");"
        )

    sql_lines.append('COMMIT;')
    sql_payload = '\n'.join(sql_lines)

    proc = subprocess.run(
        ['sg', 'docker', '-c', 'docker exec -i chyromed-postgres psql -U adib -d chyromed -v ON_ERROR_STOP=1 -q'],
        input=sql_payload,
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f'Import failed:\n{proc.stderr}')

    print(f'Imported MD rows: {len(md_rows)}')
    print(f'Imported Non-MD rows: {len(records) - len(md_rows)} (skipped {skipped_overlaps} overlapping S/Ns)')
    print(f'Total imported: {len(records)}')


if __name__ == '__main__':
    main()
