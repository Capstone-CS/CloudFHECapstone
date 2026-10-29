//code to create a card based on how many loans exist
fetch("/api/loans")
    .then(response => response.json())
    .then(loans => {

    //container for all of the cards 
    const cardContainer = document.getElementById("loanCards");
    loans.forEach(function(loan) {
            
    // Create column
    const column = document.createElement("div");
    column.className = "col-md-4 mb-3";

    // Create card
    const card = document.createElement("div");
    card.className = "card";

    // Create card body
    const cardBody = document.createElement("div");
    cardBody.className = "card-body";

    // loan type
    const title = document.createElement("h5");
    title.className = "card-title";
    title.textContent = loan.loan_type;

    // Balance
    const balance = document.createElement("p");
    balance.className = "card-text";
    balance.textContent = "Balance: $" + loan.loan_balance.toFixed(2);

    // interest rate
    const interest = document.createElement("p");
    interest.className = "card-title";
    interest.textContent = "Interest Rate: " + loan.interest_rate + "%";

    // start date
    const start = document.createElement("p");
    start.className = "card-text";
    start.textContent = "Start Date: " + loan.start_date;

    // end date
    const end = document.createElement("p");
    end.className = "card-text";
    end.textContent = "End Date: " + loan.end_date;

    // status
    const status = document.createElement("p");
    status.className = "card-text";
    status.textContent = "End Date: " + loan.status;

    // Link
    const link = document.createElement("a");
    link.className = "btn btn-primary";
    link.href = "loans.html?id=" + loan.loan_id;
    link.textContent = "View Loan";

    // Put everything together
    cardBody.appendChild(title);
    cardBody.appendChild(balance);
    cardBody.appendChild(interest);
    cardBody.appendChild(start);
    cardBody.appendChild(end);
    cardBody.appendChild(link);
    cardBody.appendChild(status);

    card.appendChild(cardBody);

    column.appendChild(card);

    cardContainer.appendChild(column);
    });
});
function calculateAnalytics(operation) {

    fetch("/api/analytics", {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },

        body: JSON.stringify({
            loan_status: "active",
            operation: operation
        })
    })

    .then(response => response.json())

    .then(data => {

        if (data.success) {

            // Container for calculation
            const cardContainer = document.getElementById("calculationContainer");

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

            // Operation
            const operation = document.createElement("p");
            operation.className = "card-text";
            operation.textContent = "Operation: " + data.operation;

            // Result
            const result = document.createElement("p");
            result.className = "card-text";
            result.textContent = "Result: " + data.result;

            // Unit
            const unit = document.createElement("p");
            unit.className = "card-text";
            unit.textContent = "Unit: " + data.unit;

            // Loan Count
            const loanCount = document.createElement("p");
            loanCount.className = "card-text";
            loanCount.textContent = "Loan Count: " + data.loan_count;

            // Put everything together
            cardBody.appendChild(operation);
            cardBody.appendChild(result);
            cardBody.appendChild(unit);
            cardBody.appendChild(loanCount);

            card.appendChild(cardBody);
            column.appendChild(card);
            cardContainer.appendChild(column);
        }

    })

    .catch(error => {
        console.error(error);
    });
}

document.getElementById("calculateAverageLoanAmount")
    .addEventListener("click", function() {
        calculateAnalytics("average_loan_amount");
    });


document.getElementById("calculateTotalBalance")
    .addEventListener("click", function() {
        calculateAnalytics("total_balance");
    });


document.getElementById("calculateAverageInterestRate")
    .addEventListener("click", function() {
        calculateAnalytics("average_interest_rate");
    });