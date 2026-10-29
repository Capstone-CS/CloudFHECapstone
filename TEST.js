var test = true;

if (test) {

    const accounts = [
        {
            account_id: 1,
            account_type: "Checking",
            balance: 2500.50
        },
        {
            account_id: 2,
            account_type: "Savings",
            balance: 8300.75
        },
        {
            account_id: 3,
            account_type: "Spending",
            balance: 425.20
        }
    ];

    const cardContainer = document.getElementById("accountCards");

    accounts.forEach(function(account) {

        const column = document.createElement("div");
        column.className = "col-md-4 mb-3";

        const card = document.createElement("div");
        card.className = "card";

        const cardBody = document.createElement("div");
        cardBody.className = "card-body";

        const title = document.createElement("h5");
        title.className = "card-title";
        title.textContent = account.account_type;

        const balance = document.createElement("p");
        balance.className = "card-text";
        balance.textContent = "Balance: $" + account.balance.toFixed(2);

        const link = document.createElement("a");
        link.className = "btn btn-primary";
        link.href = "account.html?id=" + account.account_id;
        link.textContent = "View Account";

        cardBody.appendChild(title);
        cardBody.appendChild(balance);
        cardBody.appendChild(link);

        card.appendChild(cardBody);
        column.appendChild(card);
        cardContainer.appendChild(column);
    });
}


var test = true;

const params = new URLSearchParams(window.location.search);
const accountId = params.get("id");

if (test) {

    const transactions = [
        {
            transaction_id: 1,
            account_id: 1,
            transaction_type: "Deposit",
            description: "Paycheck",
            transaction_date: "2026-10-25",
            balance: 1200.00
        },
        {
            transaction_id: 2,
            account_id: 1,
            transaction_type: "Purchase",
            description: "Grocery Store",
            transaction_date: "2026-10-26",
            balance: 75.25
        },
        {
            transaction_id: 3,
            account_id: 1,
            transaction_type: "Purchase",
            description: "Coffee",
            transaction_date: "2026-10-27",
            balance: 6.50
        }
    ];

    const accountTransactions = transactions.filter(function(transaction) {
        return transaction.account_id == accountId;
    });

    const cardContainer = document.getElementById("transactionCards");

    accountTransactions.forEach(function(transaction) {

        const column = document.createElement("div");
        column.className = "col-md-4 mb-3";

        const card = document.createElement("div");
        card.className = "card";

        const cardBody = document.createElement("div");
        cardBody.className = "card-body";

        const title = document.createElement("h5");
        title.className = "card-title";
        title.textContent = transaction.transaction_type;

        const description = document.createElement("p");
        description.className = "card-text";
        description.textContent = transaction.description;

        const date = document.createElement("p");
        date.className = "card-text";
        date.textContent = transaction.transaction_date;

        const balance = document.createElement("p");
        balance.className = "card-text";
        balance.textContent = "Amount: $" + transaction.balance.toFixed(2);

        cardBody.appendChild(title);
        cardBody.appendChild(description);
        cardBody.appendChild(date);
        cardBody.appendChild(balance);

        card.appendChild(cardBody);
        column.appendChild(card);
        cardContainer.appendChild(column);
    });
}





if(test == true){

    // const dropdown = document.getElementById("dropdown-menu");

    // accounts.forEach(account => {

    //     const item = document.createElement("li");

    //     const accountType = document.createElement("p");
    //     accountType.textContent = account.account_type;

    //     const balance = document.createElement("p");
    //     balance.textContent = account.balance;

    //     item.appendChild(accountType);
    //     item.appendChild(balance);

    //     dropdown.appendChild(item);
    // });

    // Test loan data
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

    // Container for all of the cards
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

        // Loan type
        const title = document.createElement("h5");
        title.className = "card-title";
        title.textContent = loan.loan_type;

        // Balance
        const balance = document.createElement("p");
        balance.className = "card-text";
        balance.textContent =
            "Balance: $" + loan.loan_balance.toFixed(2);

        // Interest rate
        const interest = document.createElement("p");
        interest.className = "card-text";
        interest.textContent =
            "Interest Rate: " + loan.interest_rate + "%";

        // Start date
        const start = document.createElement("p");
        start.className = "card-text";
        start.textContent =
            "Start Date: " + loan.start_date;

        // End date
        const end = document.createElement("p");
        end.className = "card-text";
        end.textContent =
            "End Date: " + loan.end_date;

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

        card.appendChild(cardBody);
        column.appendChild(card);
        cardContainer.appendChild(column);
    });
    }



