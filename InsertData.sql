/*==============================================================
  CUSTOMER DATA
==============================================================*/

INSERT INTO customer
(
    customer_id,
    first_name,
    last_name,
    date_of_birth,
    phone,
    address,
    city,
    state,
    zip_code,
    email,
    is_active, 
    created_at
)
VALUES
(1, 'Emma', 'Carter', '1994-03-12', '330-555-0101',
 '125 Maple Street', 'Kent', 'OH', '44240',
 'emma.carter@example.com', TRUE, '2024-01-15 09:30:00'),

(2, 'Liam', 'Anderson', '1987-08-25', '330-555-0102',
 '804 Oak Avenue', 'Akron', 'OH', '44308',
 'liam.anderson@example.com', TRUE, '2024-02-20 11:15:00'),

(3, 'Sophia', 'Martinez', '1999-11-03', '330-555-0103',
 '42 Pine Lane', 'Stow', 'OH', '44224',
 'sophia.martinez@example.com', TRUE, '2024-04-08 13:45:00'),

(4, 'Noah', 'Williams', '1978-06-17', '330-555-0104',
 '911 Lakeview Drive', 'Hudson', 'OH', '44236',
 'noah.williams@example.com', TRUE, '2023-10-03 08:20:00'),

(5, 'Olivia', 'Thompson', '1991-01-29', '330-555-0105',
 '380 Cedar Road', 'Cuyahoga Falls', 'OH', '44221',
 'olivia.thompson@example.com', TRUE, '2024-06-12 15:10:00');


/*==============================================================
  WEB ACCOUNTS
==============================================================*/

INSERT INTO web_account
(
    web_account_id,
    customer_id,
    username,
    email,
    password_hash,
    account_created,
    last_login,
    account_status
)
VALUES
(1, 1, 'ecarter94', 'emma.carter@example.com',
 '$2b$12$exampleHashEmma001',
 '2024-01-15 09:35:00', '2026-09-20 18:45:00', 'Active'),

(2, 2, 'landerson87', 'liam.anderson@example.com',
 '$2b$12$exampleHashLiam002',
 '2024-02-20 11:20:00', '2026-09-21 07:30:00', 'Active'),

(3, 3, 'smartinez99', 'sophia.martinez@example.com',
 '$2b$12$exampleHashSophia003',
 '2024-04-08 13:50:00', '2026-09-19 21:15:00', 'Active'),

(4, 4, 'nwilliams78', 'noah.williams@example.com',
 '$2b$12$exampleHashNoah004',
 '2023-10-03 08:25:00', '2026-09-18 10:10:00', 'Active'),

(5, 5, 'othompson91', 'olivia.thompson@example.com',
 '$2b$12$exampleHashOlivia005',
 '2024-06-12 15:15:00', '2026-09-22 08:40:00', 'Active');


/*==============================================================
  FINANCIAL ACCOUNTS
==============================================================*/

INSERT INTO financial_account
(
    account_id,
    customer_id,
    account_type,
    account_status,
    balance,
    opened_date,
    interest_rate
)
VALUES

-- Emma Carter
(101, 1, 'Checking', 'Active', 4850.25, '2024-01-15', 0.00),
(102, 1, 'Savings',  'Active', 12750.00, '2024-01-15', 4.25),
(103, 1, 'Spending', 'Active', 8200.50, '2025-03-01', 0.00),

-- Liam Anderson
(201, 2, 'Checking', 'Active', 7250.80, '2024-02-20', 0.00),
(202, 2, 'Savings',  'Active', 25400.00, '2024-02-20', 4.10),

-- Sophia Martinez
(301, 3, 'Checking', 'Active', 2310.45, '2024-04-08', 0.00),
(302, 3, 'Savings',  'Active', 8950.75, '2024-04-08', 4.20),
(303, 3, 'Spending', 'Active', 15750.00, '2025-08-12', 0.00),

-- Noah Williams
(401, 4, 'Checking', 'Active', 10650.10, '2023-10-03', 0.00),
(402, 4, 'Savings',  'Active', 42750.25, '2023-10-03', 4.35),

-- Olivia Thompson
(501, 5, 'Checking', 'Active', 5680.90, '2024-06-12', 0.00),
(502, 5, 'Savings',  'Active', 18400.00, '2024-06-12', 4.15),
(503, 5, 'Spending', 'Active', 30500.75, '2025-01-20', 0.00);


/*==============================================================
  FINANCIAL TRANSACTIONS
==============================================================*/

INSERT INTO financial_transaction
(
    transaction_id,
    account_id,
    transaction_date,
    transaction_type,
    description,
    amount,
    balance_after
)
VALUES

-- Emma
(1001, 101, '2026-09-01 08:00:00', 'Deposit',
 'Payroll Deposit', 2800.00, 5200.25),

(1002, 101, '2026-09-03 13:15:00', 'Withdrawal',
 'Rent Payment', -1250.00, 3950.25),

(1003, 101, '2026-09-10 17:30:00', 'Deposit',
 'Freelance Payment', 900.00, 4850.25),

(1004, 102, '2026-09-02 09:00:00', 'Deposit',
 'Monthly Savings', 500.00, 12750.00),

(1005, 103, '2026-09-05 10:10:00', 'Deposit',
 'Spending Account Deposit', 1200.00, 8200.50),

-- Liam
(1006, 201, '2026-09-01 08:20:00', 'Deposit',
 'Payroll Deposit', 4200.00, 7900.80),

(1007, 201, '2026-09-04 15:40:00', 'Withdrawal',
 'Mortgage Payment', -1650.00, 6250.80),

(1008, 201, '2026-09-15 08:20:00', 'Deposit',
 'Payroll Deposit', 1000.00, 7250.80),

(1009, 202, '2026-09-06 12:00:00', 'Deposit',
 'Savings Contribution', 750.00, 25400.00),

-- Sophia
(1010, 301, '2026-09-02 08:15:00', 'Deposit',
 'Payroll Deposit', 1950.00, 2760.45),

(1011, 301, '2026-09-07 18:30:00', 'Withdrawal',
 'Utility Payment', -250.00, 2510.45),

(1012, 301, '2026-09-13 14:45:00', 'Withdrawal',
 'Credit Card Payment', -200.00, 2310.45),

(1013, 302, '2026-09-05 11:30:00', 'Deposit',
 'Transfer to Savings', 400.00, 8950.75),

(1014, 303, '2026-09-08 09:15:00', 'Deposit',
 'Transfer to Spending', 1000.00, 15750.00),

-- Noah
(1015, 401, '2026-09-01 07:50:00', 'Deposit',
 'Business Income', 5500.00, 12150.10),

(1016, 401, '2026-09-03 12:20:00', 'Withdrawal',
 'Mortgage Payment', -1500.00, 10650.10),

(1017, 402, '2026-09-10 10:00:00', 'Deposit',
 'Savings Deposit', 1250.00, 42750.25),

-- Olivia
(1018, 501, '2026-09-01 08:30:00', 'Deposit',
 'Payroll Deposit', 3200.00, 6380.90),

(1019, 501, '2026-09-06 16:00:00', 'Withdrawal',
 'Rent Payment', -1400.00, 4980.90),

(1020, 501, '2026-09-15 08:30:00', 'Deposit',
 'Payroll Deposit', 700.00, 5680.90),

(1021, 502, '2026-09-09 10:30:00', 'Deposit',
 'Savings Transfer', 650.00, 18400.00),

(1022, 503, '2026-09-12 11:00:00', 'Deposit',
 'Spending Account Deposit', 1500.00, 30500.75);


/*==============================================================
  TRANSFERS
==============================================================*/

INSERT INTO transfer
(
    transfer_id,
    from_account_id,
    to_account_id,
    transfer_date,
    transfer_amount,
    description,
    status
)
VALUES
(1, 101, 102, '2026-08-15 10:30:00', 500.00,
 'Monthly savings transfer', 'Completed'),

(2, 201, 202, '2026-08-20 09:15:00', 750.00,
 'Transfer to savings', 'Completed'),

(3, 301, 302, '2026-08-25 14:20:00', 400.00,
 'Automatic savings transfer', 'Completed'),

(4, 401, 402, '2026-09-01 12:45:00', 1250.00,
 'Savings contribution', 'Completed'),

(5, 501, 502, '2026-09-04 16:10:00', 650.00,
 'Monthly savings transfer', 'Completed'),

(6, 102, 103, '2026-09-11 11:30:00', 1000.00,
 'Transfer to spending account', 'Completed'),

(7, 502, 503, '2026-09-14 13:00:00', 1500.00,
 'Transfer to spending account', 'Completed');


/*==============================================================
  LOANS
==============================================================*/

INSERT INTO loan
(
    loan_id,
    customer_id,
    loan_type,
    loan_amount,
    interest_rate,
    loan_balance,
    start_date,
    end_date,
    status
)
VALUES

-- Emma
(10001, 1, 'Auto Loan', 28500.00, 5.25,
 18450.00, '2024-06-01', '2029-06-01', 'Active'),

(10002, 1, 'Personal Loan', 8000.00, 8.75,
 4250.00, '2025-02-15', '2028-02-15', 'Active'),

(10003, 1, 'Student Loan', 22000.00, 4.50,
 16780.00, '2022-08-01', '2032-08-01', 'Active'),

-- Liam
(20001, 2, 'Mortgage', 285000.00, 5.80,
 264500.00, '2023-05-01', '2053-05-01', 'Active'),

(20002, 2, 'Auto Loan', 42000.00, 5.15,
 31750.00, '2025-01-10', '2031-01-10', 'Active'),

(20003, 2, 'Personal Loan', 12000.00, 7.95,
 8200.00, '2025-10-01', '2029-10-01', 'Active'),

-- Sophia
(30001, 3, 'Student Loan', 35000.00, 4.25,
 30200.00, '2023-09-01', '2033-09-01', 'Active'),

(30002, 3, 'Auto Loan', 19500.00, 6.10,
 14325.00, '2025-04-12', '2030-04-12', 'Active'),

-- Noah
(40001, 4, 'Mortgage', 375000.00, 4.95,
 318750.00, '2020-03-01', '2050-03-01', 'Active'),

(40002, 4, 'Home Improvement', 30000.00, 7.25,
 18750.00, '2024-07-20', '2031-07-20', 'Active'),

-- Olivia
(50001, 5, 'Mortgage', 245000.00, 5.50,
 231000.00, '2024-04-01', '2054-04-01', 'Active'),

(50002, 5, 'Auto Loan', 33500.00, 5.75,
 26900.00, '2025-07-15', '2031-07-15', 'Active'),

(50003, 5, 'Personal Loan', 10000.00, 9.10,
 6750.00, '2025-09-01', '2029-09-01', 'Active');


/*==============================================================
  LOAN PAYMENTS
==============================================================*/

INSERT INTO loan_payment
(
    payment_id,
    loan_id,
    payment_date,
    payment_amount,
    remaining_balance,
    payment_method,
    status
)
VALUES

-- Emma
(1, 10001, '2026-07-01', 550.00, 19550.00, 'Auto Draft', 'Completed'),
(2, 10001, '2026-08-01', 550.00, 19000.00, 'Auto Draft', 'Completed'),
(3, 10001, '2026-09-01', 550.00, 18450.00, 'Auto Draft', 'Completed'),

(4, 10002, '2026-07-15', 250.00, 4750.00, 'Online', 'Completed'),
(5, 10002, '2026-08-15', 250.00, 4500.00, 'Online', 'Completed'),
(6, 10002, '2026-09-15', 250.00, 4250.00, 'Online', 'Completed'),

(7, 10003, '2026-07-05', 310.00, 17400.00, 'Auto Draft', 'Completed'),
(8, 10003, '2026-08-05', 310.00, 17090.00, 'Auto Draft', 'Completed'),
(9, 10003, '2026-09-05', 310.00, 16780.00, 'Auto Draft', 'Completed'),

-- Liam
(10, 20001, '2026-07-01', 1850.00, 268200.00, 'Auto Draft', 'Completed'),
(11, 20001, '2026-08-01', 1850.00, 266350.00, 'Auto Draft', 'Completed'),
(12, 20001, '2026-09-01', 1850.00, 264500.00, 'Auto Draft', 'Completed'),

(13, 20002, '2026-07-10', 625.00, 33000.00, 'Online', 'Completed'),
(14, 20002, '2026-08-10', 625.00, 32375.00, 'Online', 'Completed'),
(15, 20002, '2026-09-10', 625.00, 31750.00, 'Online', 'Completed'),

(16, 20003, '2026-07-20', 300.00, 8800.00, 'Online', 'Completed'),
(17, 20003, '2026-08-20', 300.00, 8500.00, 'Online', 'Completed'),
(18, 20003, '2026-09-20', 300.00, 8200.00, 'Online', 'Completed'),

-- Sophia
(19, 30001, '2026-07-01', 400.00, 31000.00, 'Auto Draft', 'Completed'),
(20, 30001, '2026-08-01', 400.00, 30600.00, 'Auto Draft', 'Completed'),
(21, 30001, '2026-09-01', 400.00, 30200.00, 'Auto Draft', 'Completed'),

(22, 30002, '2026-07-12', 425.00, 15175.00, 'Online', 'Completed'),
(23, 30002, '2026-08-12', 425.00, 14750.00, 'Online', 'Completed'),
(24, 30002, '2026-09-12', 425.00, 14325.00, 'Online', 'Completed'),

-- Noah
(25, 40001, '2026-07-01', 2100.00, 322950.00, 'Auto Draft', 'Completed'),
(26, 40001, '2026-08-01', 2100.00, 320850.00, 'Auto Draft', 'Completed'),
(27, 40001, '2026-09-01', 2100.00, 318750.00, 'Auto Draft', 'Completed'),

(28, 40002, '2026-07-20', 475.00, 19700.00, 'Online', 'Completed'),
(29, 40002, '2026-08-20', 475.00, 19225.00, 'Online', 'Completed'),
(30, 40002, '2026-09-20', 475.00, 18750.00, 'Online', 'Completed'),

-- Olivia
(31, 50001, '2026-07-01', 1600.00, 234200.00, 'Auto Draft', 'Completed'),
(32, 50001, '2026-08-01', 1600.00, 232600.00, 'Auto Draft', 'Completed'),
(33, 50001, '2026-09-01', 1600.00, 231000.00, 'Auto Draft', 'Completed'),

(34, 50002, '2026-07-15', 550.00, 28000.00, 'Online', 'Completed'),
(35, 50002, '2026-08-15', 550.00, 27450.00, 'Online', 'Completed'),
(36, 50002, '2026-09-15', 550.00, 26900.00, 'Online', 'Completed'),

(37, 50003, '2026-07-05', 350.00, 7450.00, 'Online', 'Completed'),
(38, 50003, '2026-08-05', 350.00, 7100.00, 'Online', 'Completed'),
(39, 50003, '2026-09-05', 350.00, 6750.00, 'Online', 'Completed');

