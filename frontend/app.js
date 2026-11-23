
function formatDate(dateString) {
    return new Date(dateString).toLocaleDateString("en-US", {
        timeZone: "UTC",
        month: "2-digit",
        day: "2-digit",
        year: "numeric"
    });
}

async function getLoans() {
    try {
        const response = await fetch("http://127.0.0.1:5001/api/getloans");

        if (!response.ok) {
            throw new Error("Failed to fetch loans");
        }

        const data = await response.json();
        const tableBody = document.getElementById("loan-table");

        // Put the loan values on the frontend
        data.loans.forEach(loan => {
            const row = document.createElement("tr");

            loan.forEach((value, index) => {

                const cell = document.createElement("td");

                // Format start_date and end_date
                if (index === 5 || index === 6) {
                    cell.textContent = formatDate(value);
                } 
                else if (index === 3) {
                    cell.textContent = `${value}%`;
                }
                else if (index === 2 || index === 4) {
                    // Format loan amount and loan balance as USD
                    cell.textContent = Number(value).toLocaleString("en-US", {
                        style: "currency",
                        currency: "USD"
                    });
                } else {
                    cell.textContent = value;
                }

                row.appendChild(cell);
            });

            tableBody.appendChild(row);
        });

    } catch (error) {
        console.error("Error fetching loans:", error);
        throw error;
    }
}

getLoans();

function formatDate(dateString) {
    return new Date(dateString).toLocaleDateString("en-US", {
        timeZone: "UTC",
        month: "2-digit",
        day: "2-digit",
        year: "numeric"
    });
}



async function calculate(operation) {
    const results = document.getElementById("calculation-results");

    results.textContent = "Calculating...";

    try {
        const response = await fetch("http://127.0.0.1:5001/api/analytics", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                operation: operation,
                loan_status: "Active"
            })
        });

        const data = await response.json();

        console.log("Backend response:", data);

        if (!response.ok || data.success === false) {
            throw new Error(data.error || "Calculation failed");
        }

        // Format USD results with commas
        if (data.unit === "USD") {
            results.textContent = `Result: ${Number(data.result).toLocaleString("en-US", {
                style: "currency",
                currency: "USD"
            })}`;
        } else {
            results.textContent = `Result: ${data.result} ${data.unit ?? ""}`;
        }

    } catch (error) {
        console.error("Calculation error:", error);
        results.textContent = `Error: ${error.message}`;
    }
}

document.getElementById("average-amount-btn")
    .addEventListener("click", () => calculate("average_loan_amount"));

document.getElementById("total-balance-btn")
    .addEventListener("click", () => calculate("total_balance"));

document.getElementById("average-interest-btn")
    .addEventListener("click", () => calculate("average_interest_rate"));
