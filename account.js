//code to create a card based on how many accounts exist
fetch("/api/accounts")
    .then(response => response.json())
    .then(accounts => {

    //container for all of the cards 
    const cardContainer = document.getElementById("accountCards");
    accounts.forEach(function(account) {
            
    // Create column
    const column = document.createElement("div");
    column.className = "col-md-4 mb-3";

    // Create card
    const card = document.createElement("div");
    card.className = "card";

    // Create card body
    const cardBody = document.createElement("div");
    cardBody.className = "card-body";

    // Account type
    const title = document.createElement("h5");
    title.className = "card-title";
    title.textContent = account.account_type;

    // Balance
    const balance = document.createElement("p");
    balance.className = "card-text";
    balance.textContent = "Balance: $" + account.balance.toFixed(2);

    // Link
    const link = document.createElement("a");
    link.className = "btn btn-primary";
    link.href = "account.html?id=" + account.account_id;
    link.textContent = "View Account";

    // Put everything together
    cardBody.appendChild(title);
    cardBody.appendChild(balance);
    cardBody.appendChild(link);

    card.appendChild(cardBody);

    column.appendChild(card);

    cardContainer.appendChild(column);
    });
});

