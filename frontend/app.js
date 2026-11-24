
function formatDate(dateString) {
    if (!dateString) return "—";
    return new Date(dateString).toLocaleDateString("en-US", {
        timeZone: "UTC",
        month: "2-digit",
        day: "2-digit",
        year: "numeric"
    });
}

function getSelectedStatus() {
    const checked = document.querySelector('input[name="loanStatus"]:checked');
    return checked ? checked.value : "active";
}

async function getLoans() {
    const tableBody = document.getElementById("loan-table");
    tableBody.innerHTML = "<tr><td colspan='8' class='text-center text-muted'>Loading loans…</td></tr>";

    try {
        const response = await fetch("/api/getloans");

        if (!response.ok) {
            throw new Error("Failed to fetch loans");
        }

        const data = await response.json();
        tableBody.innerHTML = "";

        data.loans.forEach(loan => {
            const row = document.createElement("tr");

            const cells = [
                loan.loan_id,
                loan.loan_type,
                Number(loan.loan_amount).toLocaleString("en-US", { style: "currency", currency: "USD" }),
                `${loan.interest_rate}%`,
                Number(loan.loan_balance).toLocaleString("en-US", { style: "currency", currency: "USD" }),
                formatDate(loan.start_date),
                formatDate(loan.end_date),
                loan.status,
            ];

            cells.forEach(value => {
                const cell = document.createElement("td");
                cell.textContent = value;
                row.appendChild(cell);
            });

            tableBody.appendChild(row);
        });

    } catch (error) {
        console.error("Error fetching loans:", error);
        tableBody.innerHTML = `<tr><td colspan='8' class='text-center text-danger'>Error loading loans: ${error.message}</td></tr>`;
    }
}

getLoans();

function setButtonsDisabled(disabled) {
    ["average-amount-btn", "total-balance-btn", "average-interest-btn"].forEach(id => {
        const btn = document.getElementById(id);
        if (btn) btn.disabled = disabled;
    });
}

async function calculate(operation) {
    const results = document.getElementById("calculation-results");
    const status = getSelectedStatus();

    results.textContent = "Calculating… (FHE computation in progress)";
    setButtonsDisabled(true);

    try {
        const response = await fetch("/api/analytics", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                operation: operation,
                loan_status: status
            })
        });

        const data = await response.json();

        console.log("Backend response:", data);

        if (!response.ok || data.success === false) {
            throw new Error(data.error || "Calculation failed");
        }

        // Format USD results with commas
        if (data.unit === "USD") {
            results.textContent = `Result (${status}): ${Number(data.result).toLocaleString("en-US", {
                style: "currency",
                currency: "USD"
            })} — ${data.loan_count} loan(s) processed via FHE`;
        } else {
            results.textContent = `Result (${status}): ${data.result} ${data.unit ?? ""} — ${data.loan_count} loan(s) processed via FHE`;
        }

    } catch (error) {
        console.error("Calculation error:", error);
        results.textContent = `Error: ${error.message}`;
    } finally {
        setButtonsDisabled(false);
    }
}

document.getElementById("average-amount-btn")
    .addEventListener("click", () => calculate("average_loan_amount"));

document.getElementById("total-balance-btn")
    .addEventListener("click", () => calculate("total_balance"));

document.getElementById("average-interest-btn")
    .addEventListener("click", () => calculate("average_interest_rate"));
