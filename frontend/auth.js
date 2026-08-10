// ------------------------------
// Show / Hide Password
// ------------------------------

const togglePassword = document.getElementById("togglePassword");

if (togglePassword) {

    togglePassword.addEventListener("click", () => {

        const passwordInput = document.getElementById("password");

        if (passwordInput.type === "password") {

            passwordInput.type = "text";

            togglePassword.classList.replace("fa-eye", "fa-eye-slash");

        } else {

            passwordInput.type = "password";

            togglePassword.classList.replace("fa-eye-slash", "fa-eye");

        }

    });

}


// ------------------------------
// Register User
// ------------------------------

function registerUser() {

    const name = document.getElementById("name").value.trim();

    const email = document.getElementById("email").value.trim().toLowerCase();

    const password = document.getElementById("password").value;

    const confirmPassword = document.getElementById("confirmPassword").value;


    if (!name || !email || !password || !confirmPassword) {

        alert("Please fill all fields.");

        return;

    }


    if (password !== confirmPassword) {

        alert("Passwords do not match.");

        return;

    }


    let users = JSON.parse(localStorage.getItem("users")) || [];


    const existingUser = users.find(

        user => user.email === email

    );


    if (existingUser) {

        alert("An account already exists with this email.");

        return;

    }


    users.push({

    name: name,

    email: email,

    password: password,

    role: "Cyber Analyst",

    createdAt: new Date().toISOString()

    });


    localStorage.setItem(

        "users",

        JSON.stringify(users)

    );


    alert("Account created successfully!");

    window.location.href = "login.html";

}



// ------------------------------
// Login
// ------------------------------

function login() {

    const email = document.getElementById("email").value.trim().toLowerCase();

    const password = document.getElementById("password").value;


    if (!email || !password) {

        alert("Please enter your email and password.");

        return;

    }


    const users = JSON.parse(

        localStorage.getItem("users")

    ) || [];


    const user = users.find(

        u =>

        u.email === email &&

        u.password === password

    );


    if (!user) {

        alert("Invalid Email or Password.");

        return;

    }


    localStorage.setItem(

        "loggedInUser",

        JSON.stringify(user)

    );


    const loginButton = document.querySelector("button");

    loginButton.disabled = true;

    loginButton.innerHTML =

        '<i class="fa-solid fa-spinner fa-spin"></i> Logging In...';


    document.querySelector(".login-card")

        .classList.add("login-success");


    setTimeout(() => {

        window.location.href = "index.html";

    }, 1200);

}