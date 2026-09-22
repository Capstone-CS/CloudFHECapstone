-- Customer
CREATE TABLE customer (
    customer_id INT PRIMARY KEY,
    first_name VARCHAR(50),
    last_name VARCHAR(50),
    date_of_birth DATE,
    phone VARCHAR(20),
    address VARCHAR(100),
    city VARCHAR(50),
    state VARCHAR(20),
    zip_code VARCHAR(10),
    email VARCHAR(100),
    is_active BOOLEAN,
    created_at TIMESTAMP
);


-- Web Account
CREATE TABLE web_account (
    web_account_id INT PRIMARY KEY,
    customer_id INT REFERENCES customer(customer_id),
    username VARCHAR(50),
    email VARCHAR(100),
    password_hash VARCHAR(250),
    account_created TIMESTAMP,
    last_login TIMESTAMP,
    account_status VARCHAR(20)
);


-- Financial Account
CREATE TABLE financial_account (
    account_id INT PRIMARY KEY,
    customer_id INT REFERENCES customer(customer_id),
    account_type VARCHAR(20),
    account_status VARCHAR(20),
    balance NUMERIC(15,2),
    opened_date DATE,
    interest_rate NUMERIC(5,2)
);


-- Financial Transcation
CREATE TABLE financial_transaction (
    transaction_id INT PRIMARY KEY,
    account_id INT REFERENCES financial_account(account_id),
    transaction_date TIMESTAMP,
    transaction_type VARCHAR(20),
    description VARCHAR(100),
    amount NUMERIC(15,2),
    balance_after NUMERIC(15,2)
);


-- Transfer
CREATE TABLE transfer (
    transfer_id INT PRIMARY KEY,
    from_account_id INT REFERENCES financial_account(account_id),
    to_account_id INT REFERENCES financial_account(account_id),
    transfer_date TIMESTAMP,
    transfer_amount NUMERIC(15,2),
    description VARCHAR(100),
    status VARCHAR(20)
);


-- Loan
CREATE TABLE loan (
    loan_id INT PRIMARY KEY,
    customer_id INT REFERENCES customer(customer_id),
    loan_type VARCHAR(30),
    loan_amount NUMERIC(15,2),
    interest_rate NUMERIC(5,2),
    loan_balance NUMERIC(15,2),
    start_date DATE,
    end_date DATE,
    status VARCHAR(20)
);


-- Loan payment
CREATE TABLE loan_payment (
    payment_id INT PRIMARY KEY,
    loan_id INT REFERENCES loan(loan_id),
    payment_date DATE,
    payment_amount NUMERIC(15,2),
    remaining_balance NUMERIC(15,2),
    payment_method VARCHAR(20),
    status VARCHAR(20)
);






