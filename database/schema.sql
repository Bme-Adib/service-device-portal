CREATE TABLE IF NOT EXISTS brands (
    id SERIAL PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    logo_path TEXT
);

CREATE TABLE IF NOT EXISTS product_models (
    id SERIAL PRIMARY KEY,
    brand_id INT NOT NULL REFERENCES brands(id),
    model_name TEXT NOT NULL,
    item_code TEXT,
    UNIQUE (brand_id, model_name, item_code)
);

CREATE TABLE IF NOT EXISTS statuses (
    id SERIAL PRIMARY KEY,
    name TEXT UNIQUE NOT NULL
);

INSERT INTO statuses (name) VALUES
    ('Sold'),
    ('Stock'),
    ('On Loan'),
    ('Demo unit'),
    ('Returned Items')
ON CONFLICT (name) DO NOTHING;

CREATE TABLE IF NOT EXISTS locations_customers (
    id SERIAL PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    address TEXT,
    customer_type TEXT NOT NULL DEFAULT 'B2B' CHECK (customer_type IN ('B2B', 'B2C'))
);

CREATE TABLE IF NOT EXISTS customer_contacts (
    id SERIAL PRIMARY KEY,
    location_customer_id INT NOT NULL REFERENCES locations_customers(id) ON DELETE CASCADE,
    contact_type TEXT NOT NULL CHECK (contact_type IN ('biomed', 'procurement')),
    contact_name TEXT NOT NULL,
    phone TEXT,
    email TEXT
);

CREATE TABLE IF NOT EXISTS stock_locations (
    id SERIAL PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    address TEXT,
    phone TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

INSERT INTO stock_locations (name) VALUES ('On Premise') ON CONFLICT (name) DO NOTHING;

CREATE TABLE IF NOT EXISTS traceability_logs (
    id SERIAL PRIMARY KEY,
    is_md BOOLEAN NOT NULL,
    source_row_no INT,
    product_model_id INT REFERENCES product_models(id),
    status_id INT REFERENCES statuses(id),
    location_customer_id INT REFERENCES locations_customers(id),
    stock_location_id INT REFERENCES stock_locations(id) ON DELETE SET NULL,
    parent_device_id INT REFERENCES traceability_logs(id) ON DELETE SET NULL,
    shelf_number TEXT,
    supplier_invoice_no TEXT,
    po_number TEXT,
    date_purchased DATE,
    our_invoice_no TEXT,
    our_do_no TEXT,
    date_delivered DATE,
    serial_number TEXT,
    lot_batch_no TEXT,
    qty NUMERIC,
    remarks TEXT,
    date_installed_tnc DATE,
    last_service_date DATE,
    next_ppm_date DATE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS technical_service_reports (
    id SERIAL PRIMARY KEY,
    report_no TEXT UNIQUE NOT NULL,
    device_id INT REFERENCES traceability_logs(id) ON DELETE SET NULL,
    location_customer_id INT REFERENCES locations_customers(id) ON DELETE SET NULL,
    contact_id INT REFERENCES customer_contacts(id) ON DELETE SET NULL,
    customer_name TEXT,
    customer_address TEXT,
    attn TEXT,
    email TEXT,
    contact_number TEXT,
    reported_date DATE NOT NULL DEFAULT CURRENT_DATE,
    completion_date DATE,
    equipment_name TEXT,
    serial_number TEXT,
    service_installation BOOLEAN NOT NULL DEFAULT FALSE,
    service_repair BOOLEAN NOT NULL DEFAULT FALSE,
    service_maintenance BOOLEAN NOT NULL DEFAULT FALSE,
    service_ppm BOOLEAN NOT NULL DEFAULT FALSE,
    service_others TEXT,
    problem_details TEXT,
    job_descriptions TEXT,
    replacement_parts TEXT,
    pdf_path TEXT,
    signed_tsr_path TEXT,
    approved_by_user_id INT REFERENCES users(id) ON DELETE SET NULL,
    approved_at TIMESTAMPTZ,
    approved_stamp_path TEXT,
    approval_status TEXT NOT NULL DEFAULT 'approved' CHECK (approval_status IN ('pending', 'approved')),
    created_by_user_id INT REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tsr_devices (
    id SERIAL PRIMARY KEY,
    tsr_id INT NOT NULL REFERENCES technical_service_reports(id) ON DELETE CASCADE,
    device_id INT REFERENCES traceability_logs(id) ON DELETE SET NULL,
    sort_order INT NOT NULL DEFAULT 1,
    equipment_name TEXT,
    serial_number TEXT
);

CREATE TABLE IF NOT EXISTS tsr_attachments (
    id SERIAL PRIMARY KEY,
    tsr_id INT NOT NULL REFERENCES technical_service_reports(id) ON DELETE CASCADE,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    email TEXT,
    phone_number TEXT,
    password_hash TEXT NOT NULL,
    password_plain TEXT,
    user_type TEXT NOT NULL CHECK (user_type IN ('super_admin', 'admin', 'user', 'client', 'contractor')),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    signature_path TEXT,
    can_use_stamp BOOLEAN NOT NULL DEFAULT TRUE,
    stamp_path TEXT DEFAULT 'stamps/chyromedStamp.png',
    client_location_id INT REFERENCES locations_customers(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS device_returns (
    id SERIAL PRIMARY KEY,
    device_id INT NOT NULL REFERENCES traceability_logs(id) ON DELETE CASCADE,
    previous_status TEXT,
    previous_customer_id INT REFERENCES locations_customers(id) ON DELETE SET NULL,
    previous_customer_name TEXT,
    previous_date_delivered DATE,
    previous_our_invoice_no TEXT,
    previous_our_do_no TEXT,
    return_remark TEXT NOT NULL,
    returned_by_user_id INT REFERENCES users(id) ON DELETE SET NULL,
    returned_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS spare_parts (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    part_number TEXT,
    product_model_id INT REFERENCES product_models(id) ON DELETE SET NULL,
    part_type TEXT NOT NULL CHECK (part_type IN ('Electronic', 'Electrical', 'Mechanical')),
    serial_number TEXT,
    qty NUMERIC NOT NULL DEFAULT 0,
    min_qty NUMERIC NOT NULL DEFAULT 0,
    cost_price NUMERIC(12,2),
    selling_price NUMERIC(12,2),
    stock_location_id INT REFERENCES stock_locations(id) ON DELETE SET NULL,
    shelf_number TEXT,
    supplier_name TEXT,
    date_purchased DATE,
    description TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS spare_part_transactions (
    id SERIAL PRIMARY KEY,
    spare_part_id INT NOT NULL REFERENCES spare_parts(id) ON DELETE CASCADE,
    action_type TEXT NOT NULL CHECK (action_type IN ('Used in TSR', 'Sold')),
    qty NUMERIC NOT NULL,
    unit_price NUMERIC(12,2),
    tsr_id INT REFERENCES technical_service_reports(id) ON DELETE SET NULL,
    location_customer_id INT REFERENCES locations_customers(id) ON DELETE SET NULL,
    invoice_no TEXT,
    action_date DATE NOT NULL DEFAULT CURRENT_DATE,
    notes TEXT,
    created_by_user_id INT REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS device_images (
    id SERIAL PRIMARY KEY,
    device_id INT NOT NULL REFERENCES traceability_logs(id) ON DELETE CASCADE,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS spare_part_images (
    id SERIAL PRIMARY KEY,
    spare_part_id INT NOT NULL REFERENCES spare_parts(id) ON DELETE CASCADE,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS model_images (
    id SERIAL PRIMARY KEY,
    product_model_id INT NOT NULL REFERENCES product_models(id) ON DELETE CASCADE,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS contractor_clients (
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    location_customer_id INT NOT NULL REFERENCES locations_customers(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, location_customer_id)
);

CREATE TABLE IF NOT EXISTS contractor_devices (
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id INT NOT NULL REFERENCES traceability_logs(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, device_id)
);

CREATE TABLE IF NOT EXISTS client_user_clients (
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    location_customer_id INT NOT NULL REFERENCES locations_customers(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, location_customer_id)
);

CREATE TABLE IF NOT EXISTS activity_logs (
    id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(id) ON DELETE SET NULL,
    user_name TEXT NOT NULL,
    user_type TEXT,
    category TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT,
    entity_id TEXT,
    entity_label TEXT,
    details TEXT,
    ip_address TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_activity_logs_created_at ON activity_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_activity_logs_category ON activity_logs(category);

CREATE TABLE IF NOT EXISTS white_label_settings (
    id INT PRIMARY KEY DEFAULT 1,
    brand_name TEXT NOT NULL DEFAULT 'Chyromed Works',
    company_name TEXT NOT NULL DEFAULT 'Chyromed Works Sdn Bhd (1291717-V)',
    company_address TEXT NOT NULL DEFAULT '39 3, Jalan Medan Setia 1, Bukit Damansara, 50490 Kuala Lumpur, Wilayah Persekutuan Kuala Lumpur',
    primary_color TEXT NOT NULL DEFAULT '#009b86',
    logo_filename TEXT NOT NULL DEFAULT 'chyromed.jpg',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO white_label_settings (id, brand_name, company_name, company_address, primary_color, logo_filename)
VALUES (1, 'Chyromed Works', 'Chyromed Works Sdn Bhd (1291717-V)', '39 3, Jalan Medan Setia 1, Bukit Damansara, 50490 Kuala Lumpur, Wilayah Persekutuan Kuala Lumpur', '#009b86', 'chyromed.jpg')
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS brand_documents (
    id SERIAL PRIMARY KEY,
    brand_id INT NOT NULL REFERENCES brands(id) ON DELETE CASCADE,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    uploaded_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS model_documents (
    id SERIAL PRIMARY KEY,
    model_id INT NOT NULL REFERENCES product_models(id) ON DELETE CASCADE,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    uploaded_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

GRANT USAGE ON SCHEMA public TO web_anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON brands, product_models, device_images, spare_part_images, model_images, contractor_clients, contractor_devices, client_user_clients, brand_documents, model_documents TO web_anon;
GRANT SELECT, INSERT ON activity_logs TO web_anon;
GRANT SELECT, INSERT, UPDATE ON white_label_settings TO web_anon;
GRANT SELECT, INSERT, UPDATE ON locations_customers, stock_locations, traceability_logs, technical_service_reports, device_returns TO web_anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON customer_contacts, tsr_devices, tsr_attachments, spare_parts, spare_part_transactions TO web_anon;
GRANT SELECT, INSERT, UPDATE ON users TO web_anon;
GRANT SELECT ON statuses TO web_anon;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO web_anon;
NOTIFY pgrst, 'reload schema';
