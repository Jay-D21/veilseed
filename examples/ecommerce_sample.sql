-- VeilSeed Sample Multi-Table SQL Dump
CREATE TABLE organizations (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    billing_email TEXT NOT NULL
);

CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    ssn TEXT NOT NULL,
    birth_date TEXT NOT NULL
);

CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    customer_email TEXT NOT NULL,
    card_number TEXT NOT NULL,
    total_cents INTEGER NOT NULL
);

INSERT INTO organizations (id, name, billing_email) VALUES
(1, 'Acme Cloud Inc', 'billing@acmecorp.com'),
(2, 'Northstar Labs', 'finance@northstar.io');

INSERT INTO users (id, org_id, full_name, email, phone, ssn, birth_date) VALUES
(1, 1, 'Alice Johnson', 'alice.johnson@realcorp.com', '+1 (415) 555-0101', '123-45-6789', '1990-04-12'),
(2, 1, 'Bob Smith', 'bob.smith@realcorp.com', '+1 (415) 555-0102', '234-56-7890', '1986-11-23'),
(3, 2, 'Carol Patel', 'carol.patel@northstar.io', '+1 (206) 555-0199', '345-67-8901', '1993-07-04');

INSERT INTO orders (id, user_id, customer_email, card_number, total_cents) VALUES
(101, 1, 'alice.johnson@realcorp.com', '4532-0151-1283-0366', 14900),
(102, 2, 'bob.smith@realcorp.com', '4532-0151-1283-0366', 4900),
(103, 3, 'carol.patel@northstar.io', '4532-0151-1283-0366', 29900);
