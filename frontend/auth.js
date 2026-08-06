// ------------------------------
// Show / Hide Password
// ------------------------------

const togglePassword = document.getElementById("togglePassword");

if (togglePassword) {

    togglePassword.addEventListener("click", () => {

        const passwordInput = document.getElementById("password");

        if (passwordInput.type === "password") {

            passwordInput.type = "text";

            togglePassword.classList.remove("fa-eye");
            togglePassword.classList.add("fa-eye-slash");

        } else {

            passwordInput.type = "password";

            togglePassword.classList.remove("fa-eye-slash");
            togglePassword.classList.add("fa-eye");

        }

    });

}

// ------------------------------
// Temporary Login
// ------------------------------

function login() {

    const email = document.getElementById("email").value.trim();

    const password = document.getElementById("password").value.trim();

    if (email === "" || password === "") {

        alert("Please enter your email and password.");

        return;

    }

    const loginButton = document.querySelector("button");

    loginButton.disabled = true;

    loginButton.innerHTML =
        '<i class="fa-solid fa-spinner fa-spin"></i> Logging In...';

    document.querySelector(".login-card").classList.add("login-success");

    setTimeout(() => {

        window.location.href = "index.html";

    }, 1500);

}