// setPassword.js - bcrypt er nødvendigt for at hashe password, og fs til at læse/skrivere users.json. 

const bcrypt = require("bcrypt");
const fs = require("fs/promises");
const path = require("path");

const USERS_PATH = path.join(__dirname, "data", "users.json");

async function setPassword(username, newPassword) {
    const users = JSON.parse(await fs.readFile(USERS_PATH, "utf-8"));
    const user = users.find(u => u.username === username);

    if (!user) {
        console.error("Bruger ikke fundet");
        return;
    }

    user.passwordHash = await bcrypt.hash(newPassword, 10);
    await fs.writeFile(USERS_PATH, JSON.stringify(users, null, 2));
    console.log("Password opdateret");
}

// Eksempel på at sætte password for en bruger. Anvend dette kodeord til at logge ind.
// setPassword("OliMusic", "OliversKode").catch(console.error);
// setPassword("Love2Code", "LottesKode").catch(console.error);