// ------------------------------------
// Load Logged-in User
// ------------------------------------

document.addEventListener("DOMContentLoaded", () => {

    const loggedInUser = JSON.parse(
        localStorage.getItem("loggedInUser")
    );

    // If user is not logged in
    if (!loggedInUser) {

        window.location.href = "login.html";

        return;

    }


    // ------------------------------------
    // Basic Profile Information
    // ------------------------------------

    const name =
        loggedInUser.name || "User";

    const email =
        loggedInUser.email || "Not available";

    const role =
        loggedInUser.role || "Cyber Analyst";


    // Name
    const profileName =
        document.getElementById("profileName");

    if (profileName) {

        profileName.textContent = name;

    }


    // Full Name
    const fullName =
        document.getElementById("profileFullName");

    if (fullName) {

        fullName.textContent = name;

    }


    // Email
    const profileEmail =
        document.getElementById("profileEmail");

    if (profileEmail) {

        profileEmail.textContent = email;

    }


    // Role
    const profileRole =
        document.getElementById("profileRole");

    if (profileRole) {

        profileRole.textContent = role;

    }


    // Role in account information
    const roleDetail =
        document.getElementById("profileRoleDetail");

    if (roleDetail) {

        roleDetail.textContent = role;

    }


    // ------------------------------------
    // Avatar
    // ------------------------------------

    const avatar =
        document.getElementById("profileAvatar");

    if (avatar) {

        avatar.textContent =
            name.charAt(0).toUpperCase();

    }


    // ------------------------------------
    // Account Created Date
    // ------------------------------------

    const joined =
        document.getElementById("profileJoined");

    if (joined) {

        if (loggedInUser.createdAt) {

            const date =
                new Date(
                    loggedInUser.createdAt
                );

            joined.textContent =
                date.toLocaleDateString(
                    "en-IN",
                    {
                        day: "2-digit",
                        month: "short",
                        year: "numeric"
                    }
                );

        } else {

            joined.textContent =
                "Not available";

        }

    }


    // ------------------------------------
    // Scan Statistics
    // ------------------------------------

    loadScanStatistics();

});


// ------------------------------------
// Scan Statistics
// ------------------------------------

function loadScanStatistics() {

    const history =
        JSON.parse(
            localStorage.getItem("scanHistory")
        ) || [];


    let websiteScans = 0;
    let emailScans = 0;
    let threatsDetected = 0;
    let safeScans = 0;


    history.forEach(scan => {

        const type =
            String(scan.type || "")
                .toUpperCase();

        const result =
            String(
                scan.result ||
                scan.classification ||
                ""
            ).toUpperCase();


        // Website
        if (type === "WEBSITE") {

            websiteScans++;

        }


        // Email
        if (type === "EMAIL") {

            emailScans++;

        }


        // Threat
        if (
            result === "PHISHING" ||
            result === "MALICIOUS"
        ) {

            threatsDetected++;

        }


        // Safe
        if (
            result === "SAFE" ||
            result === "LEGITIMATE"
        ) {

            safeScans++;

        }

    });


    document.getElementById(
        "websiteScans"
    ).textContent = websiteScans;


    document.getElementById(
        "emailScans"
    ).textContent = emailScans;


    document.getElementById(
        "threatsDetected"
    ).textContent = threatsDetected;


    document.getElementById(
        "safeScans"
    ).textContent = safeScans;

}


// ------------------------------------
// Logout
// ------------------------------------

function logout() {

    localStorage.removeItem(
        "loggedInUser"
    );

    window.location.href =
        "login.html";

}