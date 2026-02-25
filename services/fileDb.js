// services/fileDb.js
const bcrypt = require("bcrypt");
const fs = require("fs/promises");
const path = require("path");

const USERS_PATH = path.join(__dirname, "..", "data", "users.json");


// Hent alle brugere. Returnerer et array af brugere.
async function getUsers() {
    const raw = await fs.readFile(USERS_PATH, "utf-8");
    const users = JSON.parse(raw);
    if (!Array.isArray(users)) throw new Error("users.json skal være et array");
    return users;
}


// Hent bruger baseret på username. Returnerer null hvis ikke fundet. Bruges til login for at finde bruger og sammenligne password.
async function findUserByUsername(username) {
    const users = await getUsers();
    return users.find(u => u.username === username) || null;
}


// Hent bruger baseret på id. Returnerer null hvis ikke fundet. bruges til at hente brugerdata til profil siden baseret på userId i sessionen, så brugeren kun kan se sin egen profil.
async function findUserById(id) {
    const users = await getUsers();
    return users.find(u => u.id === id) || null;
}



// Opdaterer password for en bruger baseret på userId. Returnerer true hvis opdateringen lykkedes, ellers false.
async function updatePassword(userId, newPassword) {
    const users = JSON.parse(await fs.readFile(USERS_PATH, "utf-8"));
    const user = users.find(u => u.id === userId);

    if (!user) return false;

    user.passwordHash = await bcrypt.hash(newPassword, 10);
    await fs.writeFile(USERS_PATH, JSON.stringify(users, null, 2));
    return true;
}

module.exports = {
    getUsers,
    findUserByUsername,
    findUserById,
    updatePassword,
};