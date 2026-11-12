var test = true;

const params = new URLSearchParams(window.location.search);
const loanId = params.get("id");

if (test) {

    // Same loans as home page
    const loans = [
        {
            loan_id: 1,
            loan_type: "Auto Loan",
            loan_balance: 12500.00,
            interest_rate: 5.25,
            start_date: "2025-01-15",
            end_date: "2030-01-15"
        },
        {
            loan_id: 2,
            loan_type: "Personal Loan",
            loan_balance: 4200.50,
            interest_rate: 7.50,
            start_date: "2025-06-01",
            end_date: "2028-06-01"
        },
        {
            loan_id: 3,
            loan_type: "Home Loan",
            loan_balance: 185000.00,
            interest_rate: 4.75,
            start_date: "2024-03-20",
            end_date: "2054-03-20"
        }
    ];

    // Find selected loan
    const loan = loans.find(function(loan) {
        return loan.loan_id == loanId;
    });

    // Test payment data
    const payments = [
        {
            payment_id: 1,
            loan_id: 1,
            payment_amount: 500.00,
            payment_method: "Bank Transfer",
            payment_date: "2026-08-15",
            remaining_balance: 13500.00
        },
        {
            payment_id: 2,
            loan_id: 1,
            payment_amount: 500.00,
            payment_method: "Bank Transfer",
            payment_date: "2026-09-15",
            remaining_balance: 13000.00
        },
        {
            payment_id: 3,
            loan_id: 1,
            payment_amount: 500.00,
            payment_method: "Bank Transfer",
            payment_date: "2026-10-15",
            remaining_balance: 12500.00
        },
        {
            payment_id: 4,
            loan_id: 2,
            payment_amount: 300.00,
            payment_method: "Debit Card",
            payment_date: "2026-10-01",
            remaining_balance: 4200.50
        },
        {
            payment_id: 5,
            loan_id: 3,
            payment_amount: 1500.00,
            payment_method: "Bank Transfer",
            payment_date: "2026-10-20",
            remaining_balance: 185000.00
        }
    ];

    // Only payments for the loan that was clicked
    const loanPayments = payments.filter(function(payment) {
        return payment.loan_id == loanId;
    });

    const cardContainer = document.getElementById("paymentCards");

    loanPayments.forEach(function(payment) {

        const column = document.createElement("div");
        column.className = "col-md-4 mb-3";

        const card = document.createElement("div");
        card.className = "card";

        const cardBody = document.createElement("div");
        cardBody.className = "card-body";

        const paymentAmount = document.createElement("p");
        paymentAmount.className = "card-text";
        paymentAmount.textContent =
            "Payment Amount: $" + payment.payment_amount.toFixed(2);

        const method = document.createElement("p");
        method.className = "card-text";
        method.textContent =
            "Payment Method: " + payment.payment_method;

        const date = document.createElement("p");
        date.className = "card-text";
        date.textContent =
            "Payment Date: " + payment.payment_date;

        const balance = document.createElement("p");
        balance.className = "card-text";
        balance.textContent =
            "Remaining Balance: $" + payment.remaining_balance.toFixed(2);

        cardBody.appendChild(paymentAmount);
        cardBody.appendChild(method);
        cardBody.appendChild(date);
        cardBody.appendChild(balance);

        card.appendChild(cardBody);
        column.appendChild(card);
        cardContainer.appendChild(column);
    });
}


// Tests for the analytics using FHE. Right now uses fake data to make sure web dashboard side works
function calculateAnalytics(operation) {

    let data;

    // Average Loan Amount
    if (operation == "average_loan_amount") {

        data = {
            success: true,
            loan_status: "active",
            operation: "average_loan_amount",
            result: 67233.50,
            unit: "USD",
            loan_count: 3,
            approximate: true
        };
    }

    // Total Balance
    else if (operation == "total_balance") {

        data = {
            success: true,
            loan_status: "active",
            operation: "total_balance",
            result: 201700.50,
            unit: "USD",
            loan_count: 3,
            approximate: true
        };
    }

    // Average Interest Rate
    else if (operation == "average_interest_rate") {

        data = {
            success: true,
            loan_status: "active",
            operation: "average_interest_rate",
            result: 5.83,
            unit: "%",
            loan_count: 3,
            approximate: true
        };
    }

    // Display test data
    createCalculationCard(data);
}


// Creates the card that displays the calculation
function createCalculationCard(data) {

    if (data.success) {

        // Container for calculation cards
        const cardContainer =
            document.getElementById("calculationContainer");

        // Clear the old html so the new html replaces it when a new claculation is performed 
        cardContainer.innerHTML = "";

        // Create column
        const column = document.createElement("div");
        column.className = "col-md-4 mb-3";

        // Create card
        const card = document.createElement("div");
        card.className = "card";

        // Create card body
        const cardBody = document.createElement("div");
        cardBody.className = "card-body";

        // Operation Type
        const operation = document.createElement("p");
        operation.className = "card-text";
        operation.textContent =
            "Operation: " + data.operation;

        // Result
        const result = document.createElement("p");
        result.className = "card-text";
        result.textContent =
            "Result: " + data.result;

        // Unit
        const unit = document.createElement("p");
        unit.className = "card-text";
        unit.textContent =
            "Unit: " + data.unit;

        // Loan Count
        const loanCount = document.createElement("p");
        loanCount.className = "card-text";
        loanCount.textContent =
            "Loan Count: " + data.loan_count;

        // Put everything together
        cardBody.appendChild(operation);
        cardBody.appendChild(result);
        cardBody.appendChild(unit);
        cardBody.appendChild(loanCount);

        card.appendChild(cardBody);
        column.appendChild(card);
        cardContainer.appendChild(column);
    }
}


// Average Loan Amount button
document.getElementById("calculateAverageLoanAmount")
    .addEventListener("click", function() {

        calculateAnalytics("average_loan_amount");

    });


// Total Balance button
document.getElementById("calculateTotalBalance")
    .addEventListener("click", function() {

        calculateAnalytics("total_balance");

    });


// Average Interest Rate button
document.getElementById("calculateAverageInterestRate")
    .addEventListener("click", function() {

        calculateAnalytics("average_interest_rate");

    });