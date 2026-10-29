//code to create a card based on how many accounts exist
fetch("/api/profile")
    .then(response => response.json())
    .then(profile => {

    //container for all of the cards 
    const cardContainer = document.getElementById("profileCard");
            
    // Create column
    const column = document.createElement("div");
    column.className = "col-md-4 mb-3";

    // Create card
    const card = document.createElement("div");
    card.className = "card";

    // Create card body
    const cardBody = document.createElement("div");
    cardBody.className = "card-body";

    // Name
    const title = document.createElement("h5");
    title.className = "card-title";
    title.textContent = profile.first_name + " " + profile.last_name;

    // DOB
    const dob = document.createElement("p");
    dob.className = "card-text";
    dob.textContent = "Date" + profile.date_of_birth;

    // Phone
    const phone = document.createElement("p");
    phone.className = "card-text";
    phone.textContent = "Phone: " + profile.phone;

    // Address
    const address = document.createElement("p");
    address.className = "card-text";
    address.textContent = "Address: " + profile.address;

    // City
    const city = document.createElement("p");
    city.className = "card-text";
    city.textContent = "City: " + profile.city;

    // State
    const state = document.createElement("p");
    state.className = "card-text";
    state.textContent = "State: " + profile.state;

    // Zip Code
    const zipCode = document.createElement("p");
    zipCode.className = "card-text";
    zipCode.textContent = "Zip Code: " + profile.zip_code;

    // Created At
    const createdAt = document.createElement("p");
    createdAt.className = "card-text";
    createdAt.textContent = "Created At: " + profile.created_at;

    //logout button 
    const button = document.getElementById("logout");
    button.className = "btn btn-primary";
    button.textContent = "Logout" 
    button.addEventListener("click", function() {
        fetch("/api/logout", {
            method: "POST"
        })
        .then(response => {
            if (response.ok) {
                window.location.href = "index.html";
            }
        });
    });

    // Put everything together
    cardBody.appendChild(title);
    cardBody.appendChild(dob);
    cardBody.appendChild(phone);
    cardBody.appendChild(address);
    cardBody.appendChild(city);
    cardBody.appendChild(state);
    cardBody.appendChild(zipCode);
    cardBody.appendChild(createdAt);
    cardBody.appendChild(button);

    card.appendChild(cardBody);

    column.appendChild(card);

    cardContainer.appendChild(column);
    });









