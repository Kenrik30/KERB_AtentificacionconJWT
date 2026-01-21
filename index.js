const express = require(`express`);
const mongoose = require(`mongoose`);
const bcrypt = require(`bcrypt`);
const jwt = require(`jsonwebtoken`);

const app = express();
const port = 3000; // Puedes cambiar el numero de puerto si lo deseas
const hostname = `127.0.0.1`;

//Configuracion de conexion a la base de datos
mongoose.connect(`mongodb://localhost:27017/practica4`, {
    
});

const db = mongoose.connection;
db.on("error", (error) => console.log(error));
db.on("open", () => console.log("Database connection successful"));
//Definicion del esquema de usuario
const userSchema = new mongoose.Schema({
    username: { type: String, unique: true },
    password: String,
});

const User = mongoose.model(`User`, userSchema);
app.use(express.json());

//Ruta de inicio de sesión 
app.post(`/login`, async (req, res) => {
    const { username, password } = req.body;

    try {
        //Verificar si el usuario existe
        const user = await User.findOne({ username});
        if (!user) {
            return res.status(404).json({ message: `Usuario no encontrado`});    
        }

        //verificar la contraseña
        const validPassword = await bcrypt.compare(password, user.password);
        if (!validPassword) {
            return res.status(401).json({ message: `Contraseña incorrecta`});
        }

        //Generar y devolver el token JWT
        const token = jwt.sign({userId: user._id}, `secret_key`);
        res.json({ token });
    } catch (error) {
        res.status(500).json({ message: `Error en el servidor`});
    }
});

//Ruta para creación de usuario
app.post(`/register`, async (req, res) => {
    const { username, password } = req.body;

    try {
        // verificar si el usuario existe
        const existingUser = await User.findOne({ username });
        if (existingUser) {
            return res.status(409).json({ message: `El usuario ya existe`});
        }
        
        //Hashear la contraseña
        const hashedPassword = await bcrypt.hash(password, 10);

        //Crear el nuevo usuario
        const newUser = new User({ username, password: hashedPassword});
        await newUser.save();

        res.status(201).json({ message: `Usuario creado exitosamente`});       
    } catch(error) {
        res.status(500).json({ message: `Error en el servidor`});
    }
});

//Middlware para verificar el token JWT
const verifyToken = (req, res, next) => {
    const token = req.headers[`authorization`];

    if (!token) {
        return res.status(401).json({ message: `No se proporciono token`});
    }

    jwt.verify(token, `secret_key`, (err, decoded) => {
        if (err) {
            return res.status(401).json({ message: `Token invalido`});
        }

    req.userId = decoded.userId;
    next();
});
};

//Ruta protegida
app.get(`/protected`, verifyToken, (req, res) => {
    res.json({ message: `Ruta protegida`});
});

//Iniciar el servidor
app.listen(port, () => {
    console.log(`Servidor iniciado en http://${hostname}:${port}/`);
});