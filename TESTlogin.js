var test = true;

const loginForm = document.getElementById("loginForm");

loginForm.addEventListener("submit", function(event) {

    // Prevent page from refreshing
    event.preventDefault();

    // Get username and password
    const username = document.getElementById("username").value;
    const password = document.getElementById("password").value;

    if (test) {

        // Test user
        const user = {
            username: "testuser",
            password: "password123"
        };

        // Check login
        if (
            username == user.username &&
            password == user.password
        ) {

            // Go to home page
            window.location.href = "home.html";

        }
        else {

            document.getElementById("loginError").textContent =
                "Invalid username or password.";
        }
    }

});