const params = new URLSearchParams(window.location.search);
const accountId = params.get("id");

fetch("/api/accounts/" + accountId)
    .then(response => response.json())
    .then(account => {

        //info for account
        const accountContainer = document.getElementById("accountContainer")

        //info for each transcaction
        fetch("/api/accounts/" + accountId + "/transactions")
            .then(response => response.json())
            .then(transactions => {
                //container for all of the cards 
                const cardContainer = document.getElementById("transactionCards");
                transactions.forEach(function(transaction) {
            
                // Create column
                const column = document.createElement("div");
                column.className = "col-md-4 mb-3";

                // Create card
                const card = document.createElement("div");
                card.className = "card";

                // Create card body
                const cardBody = document.createElement("div");
                cardBody.className = "card-body";

                //Transaction Type
                const title = document.createElement("h5");
                title.className = "card-title";
                title.textContent = transaction.transaction_type;

                // Description
                const description = document.createElement("p");
                description.className = "card-text";
                description.textContent = transaction.description;

                //Transaction Date
                const date = document.createElement("p");
                date.className = "card-text";
                date.textContent = transaction.transaction_date;

                // Amount
                const balance = document.createElement("p");
                balance.className = "card-text";
                balance.textContent = "Balance: $" + transaction.balance.toFixed(2);


                // Put everything together
                cardBody.appendChild(title);
                cardBody.appendChild(description);
                cardBody.appendChild(date);
                cardBody.appendChild(balance);

                card.appendChild(cardBody);

                column.appendChild(card);

                accountContainer.appendChild(column);
                });
            });
});
