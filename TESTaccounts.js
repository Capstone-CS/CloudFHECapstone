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
            account_id: 2,
            transaction_type: "Purchase",
            description: "Grocery Store",
            transaction_date: "2026-10-26",
            balance: 75.25
        },
        {
            transaction_id: 3,
            account_id: 3,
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

