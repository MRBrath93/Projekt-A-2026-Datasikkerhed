// server.js
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcrypt");
const helmet = require("helmet");
const path = require("path");
require("dotenv").config();
if (!process.env.SESSION_SECRET) {
    throw new Error("SESSION_SECRET mangler. Opret en .env med SESSION_SECRET=...");
}

const requireAuth = require("./middleware/requireAuth");
const { findUserByUsername, findUserById, updatePassword } = require("./services/fileDb");

// Opret Express app
const app = express();

// Security headers vha. Helmet middleware. Det hjælper med at sætte en række HTTP headers for at beskytte mod velkendte sårbarheder.
app.use(helmet());

// Body parsing
app.use(express.urlencoded({ extended: false }));

// Static files. Sørg for at have en "public" mappe med CSS/JS/billeder hvis nødvendigt
app.use(express.static(path.join(__dirname, "public")));

// View engine. Ønske om at anvende EJS til server-side rendering
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

// Sessions
app.use(
    session({
        secret: process.env.SESSION_SECRET,
        resave: false, // Undgå at gemme session hvis den ikke er ændret, hvilket kan forbedre ydeevnen og reducere unødvendige skrivninger til session store
        saveUninitialized: false,
        cookie: {
            httpOnly: true,
            sameSite: "lax", // Beskytter mod CSRF ved at forhindre cookies i at blive sendt på tværs af sites. "lax" tillader dog cookies på top-level navigation
            secure: false, // Sæt til true hvis du kører over HTTPS, så sendes cookies kun over sikre forbindelser
            maxAge: 1000 * 60 * 60, // 1 time før session udløber og brugeren logges ud. Juster efter behov.
        },
    })
);

// Routes.
app.get("/", (req, res) => {
    // Hvis brugeren allerede er logget ind, send dem til profil siden, ellers til login
    if (req.session.userId) return res.redirect("/profile");
    res.redirect("/login");
});

app.get("/login", (req, res) => {
    // Hvis brugeren allerede er logget ind, send dem til profil siden, ellers til login
    if (req.session.userId) return res.redirect("/profile");
    // res.render("login": Find views/login.ejs og render den, send evt. error besked hvis der er en)
    res.render("login", { error: null });
});


app.post("/login", async (req, res) => {
    try {
        // Validering af input. Det er vigtigt at sikre, at vi har både username og password, og at de er strings. Trim for at fjerne unødvendige mellemrum.
        const username = String(req.body.username || "").trim();
        const password = String(req.body.password || "");

        // Bevidst dårlig fejl for ikke at afsløre om brugeren findes
        const invalidMsg = "Forkert brugernavn eller password.";

        if (!username || !password) {
            return res.status(400).render("login", { error: invalidMsg });
        }

        // Find bruger i "database" (users.json)
        const user = await findUserByUsername(username);
        if (!user) {
            return res.status(401).render("login", { error: invalidMsg });
        }

        // Sammenlign det indtastede password med det hash'ede password i filen
        const ok = await bcrypt.compare(password, user.passwordHash);
        if (!ok) {
            return res.status(401).render("login", { error: invalidMsg });
        }

        // Login success
        req.session.userId = user.id;
        res.redirect("/profile");
    } catch (err) {
        console.error(err);
        res.status(500).render("login", { error: "Serverfejl. Prøv igen." });
    }
});


// Route for at vise brugerens profil. Det er vigtigt at beskytte denne route med requireAuth middleware, så kun loggede ind brugere kan se deres profil.
app.get("/profile", requireAuth, async (req, res) => {
    try {
        // Hent brugerdata baseret på userId i sessionen. Det sikrer, at brugeren kun kan se sin egen profil, og ikke andres.
        const userId = req.session.userId;
        const user = await findUserById(userId);

        if (!user) {
            // Hvis user slettes fra filen men session stadig lever
            req.session.destroy(() => { });
            return res.redirect("/login");
        }

        // Render kun den loggede ind bruger (vigtigt!)
        res.render("profile", { user, message: null });
    } catch (err) {
        console.error(err);
        res.status(500).send("Serverfejl.");
    }
});

// Route for at håndtere logout. Det er vigtigt at ødelægge sessionen på serveren og slette cookie i browseren for at sikre, at brugeren ikke længere er autentificeret.
app.post("/logout", (req, res) => {
    req.session.destroy(() => {
        res.clearCookie("connect.sid");
        res.redirect("/login");
    });
});


// Route for at håndtere password-skift. Det er vigtigt at beskytte denne route med requireAuth middleware, så kun loggede ind brugere kan ændre deres password.
app.post("/change-password", requireAuth, async (req, res) => {
    const { currentPassword, newPassword, confirmPassword } = req.body;

    if (!currentPassword || !newPassword || !confirmPassword) {
        return res.render("profile", {
            user: await findUserById(req.session.userId),
            message: "Alle felter skal udfyldes.",
        });
    }

    if (newPassword !== confirmPassword) {
        return res.render("profile", {
            user: await findUserById(req.session.userId),
            message: "De nye passwords matcher ikke.",
        });
    }

    const user = await findUserById(req.session.userId);

    const ok = await bcrypt.compare(currentPassword, user.passwordHash);
    if (!ok) {
        return res.render("profile", {
            user,
            message: "Nuværende password er forkert.",
        });
    }

    await updatePassword(user.id, newPassword);

    req.session.destroy(() => {
        res.redirect("/login");
    });
});

const PORT = process.env.PORT;
app.listen(PORT, () => console.log(`Server kører på http://localhost:${PORT}`));