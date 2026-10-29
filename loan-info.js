const params = new URLSearchParams(window.location.search);
const loanId = params.get("id");

fetch("/api/loans/" + loanId)
    .then(response => response.json())
    .then(loan => {

        // Info for loan
        const loanContainer = document.getElementById("loanContainer");


        // Info for each payment
        fetch("/api/loans/" + loanId + "/payments")
            .then(response => response.json())
            .then(payments => {

                // Container for all payment cards
                const cardContainer = document.getElementById("paymentCards");

                payments.forEach(function(payment) {

                    // Create column
                    const column = document.createElement("div");
                    column.className = "col-md-4 mb-3";

                    // Create card
                    const card = document.createElement("div");
                    card.className = "card";

                    // Create card body
                    const cardBody = document.createElement("div");
                    cardBody.className = "card-body";

                    // Payment amount
                    const paymentAmount = document.createElement("p");
                    paymentAmount.className = "card-text";
                    paymentAmount.textContent = "Payment Amount: $" + payment.payment_amount.toFixed(2);

                    // Payment method
                    const method = document.createElement("p");
                    method.className = "card-text";
                    method.textContent = "Payment Method: " + payment.payment_method;

                    // Payment date
                    const date = document.createElement("p");
                    date.className = "card-text";
                    date.textContent = "Payment Date: " + payment.payment_date;

                    // Remaining balance
                    const balance = document.createElement("p");
                    balance.className = "card-text";
                    balance.textContent = "Remaining Balance: $" + payment.remaining_balance.toFixed(2);

                    // Put everything together
                    cardBody.appendChild(paymentAmount);
                    cardBody.appendChild(method);
                    cardBody.appendChild(date);
                    cardBody.appendChild(balance);

                    card.appendChild(cardBody);
                    column.appendChild(card);
                    cardContainer.appendChild(column);
                });
            });
    });

