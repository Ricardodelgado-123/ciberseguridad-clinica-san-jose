const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const url = require('url');

// --- CONFIGURACION DE SEGURIDAD ---
const PORT = 3000;
const JWT_SECRET = 'ClaveSuperSecretaClinica2026!#';
const AES_KEY = crypto.createHash('sha256').update('LlaveMaestraExpedientes2026').digest();

// --- CONTROL 1: CIFRADO AES-256 PARA DATOS SENSIBLES ---
function cifrar(texto) {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv('aes-256-cbc', AES_KEY, iv);
    let enc = cipher.update(texto, 'utf8', 'hex');
    enc += cipher.final('hex');
    return iv.toString('hex') + ':' + enc;
}

function descifrar(textoCifrado) {
    const [ivHex, encHex] = textoCifrado.split(':');
    const decipher = crypto.createDecipheriv('aes-256-cbc', AES_KEY, Buffer.from(ivHex, 'hex'));
    let dec = decipher.update(encHex, 'hex', 'utf8');
    dec += decipher.final('utf8');
    return dec;
}

// --- CONTROL 2: AUTENTICACION JWT (HMAC-SHA256) ---
function b64url(str) {
    return Buffer.from(str).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function crearJWT(payload) {
    const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
    payload.exp = Math.floor(Date.now() / 1000) + 3600;
    const body = b64url(JSON.stringify(payload));
    const firma = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64')
        .replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
    return `${header}.${body}.${firma}`;
}

function verificarJWT(token) {
    const partes = token.split('.');
    if (partes.length !== 3) return null;
    const [header, body, firma] = partes;
    const esperada = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64')
        .replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
    if (firma !== esperada) return null;
    const datos = JSON.parse(Buffer.from(body.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString());
    if (datos.exp < Math.floor(Date.now() / 1000)) return null;
    return datos;
}

// --- CONTROL 3: MONITOREO Y REGISTRO DE EVENTOS (LOGS) ---
function registrarEvento(nivel, mensaje) {
    const linea = `[${new Date().toISOString()}] [${nivel}] ${mensaje}\n`;
    fs.appendFileSync('security_monitor.log', linea);
    console.log(linea.trim());
}

// --- BASE DE DATOS LOCAL SIMULADA (CON DIAGNOSTICOS CIFRADOS EN REPOSO) ---
const usuarios = [
    { id: 1, usuario: 'dr_garcia', passHash: crypto.createHash('sha256').update('Clinica2026!').digest('hex'), rol: 'medico' },
    { id: 2, usuario: 'dr_lopez',  passHash: crypto.createHash('sha256').update('Clinica2026!').digest('hex'), rol: 'medico' }
];

const pacientes = [
    { id: 101, nombre: 'Juan Perez',  diagnostico_cifrado: cifrar('Hipertension controlada - Tratamiento A'), medico_id: 1 },
    { id: 102, nombre: 'Maria Gomez', diagnostico_cifrado: cifrar('Revision anual - Expediente confidencial'), medico_id: 2 }
];

// --- SERVIDOR API REST ---
const server = http.createServer((req, res) => {
    // Cabeceras de endurecimiento HTTP (proteccion contra XSS y Clickjacking)
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', "default-src 'none'");

    const parsedUrl = url.parse(req.url, true);

    // Ruta 1: Inicio de sesion (Entrega JWT)
    if (parsedUrl.pathname === '/api/login' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => body += chunk);
        req.on('end', () => {
            try {
                const { usuario, password } = JSON.parse(body);
                const hash = crypto.createHash('sha256').update(password || '').digest('hex');
                const user = usuarios.find(u => u.usuario === usuario && u.passHash === hash);
                if (!user) {
                    registrarEvento('WARN', `Login fallido para usuario: ${usuario}`);
                    res.writeHead(401);
                    return res.end(JSON.stringify({ error: 'Credenciales invalidas' }));
                }
                const token = crearJWT({ user_id: user.id, usuario: user.usuario, rol: user.rol });
                registrarEvento('INFO', `Login exitoso y JWT emitido para: ${user.usuario}`);
                res.writeHead(200);
                return res.end(JSON.stringify({ mensaje: 'Autenticacion exitosa', token }));
            } catch {
                res.writeHead(400);
                return res.end(JSON.stringify({ error: 'JSON malformado' }));
            }
        });
        return;
    }

    // Ruta 2: Consulta de expedientes (Protegida con JWT, Anti-SQLi y Anti-IDOR)
    if (parsedUrl.pathname === '/api/pacientes' && req.method === 'GET') {
        const auth = req.headers['authorization'] || '';
        const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
        const sesion = token ? verificarJWT(token) : null;

        if (!sesion) {
            registrarEvento('ALERTA', `Intento de acceso sin JWT valido a ${req.url}`);
            res.writeHead(401);
            return res.end(JSON.stringify({ error: 'Acceso denegado: Token JWT faltante o invalido' }));
        }

        const rawId = String(parsedUrl.query.id || '');
        // Proteccion Anti-SQLi: solo permite digitos numericos estrictos
        if (!/^\d+$/.test(rawId)) {
            registrarEvento('CRITICO', `Posible ataque SQL Injection detectado en parametro id="${rawId}" por usuario ${sesion.usuario}`);
            res.writeHead(400);
            return res.end(JSON.stringify({ error: 'Parametro invalido: patron sospechoso bloqueado (Proteccion Anti-SQLi)' }));
        }

        const paciente = pacientes.find(p => p.id === Number(rawId));
        // Proteccion Anti-IDOR: verifica que el paciente pertenezca al medico autenticado
        if (!paciente || paciente.medico_id !== sesion.user_id) {
            registrarEvento('ALERTA', `Intento de acceso no autorizado (IDOR) al paciente ID=${rawId} por ${sesion.usuario}`);
            res.writeHead(403);
            return res.end(JSON.stringify({ error: 'Acceso prohibido: expediente no asignado a este medico (Proteccion Anti-IDOR)' }));
        }

        registrarEvento('INFO', `Expediente ID=${paciente.id} consultado legitimamente por ${sesion.usuario}`);
        res.writeHead(200);
        return res.end(JSON.stringify({
            id: paciente.id,
            nombre: paciente.nombre,
            diagnostico_en_bd_cifrado: paciente.diagnostico_cifrado,
            diagnostico_descifrado: descifrar(paciente.diagnostico_cifrado)
        }));
    }

    res.writeHead(404);
    res.end(JSON.stringify({ error: 'Ruta no encontrada' }));
});

server.listen(PORT, () => {
    registrarEvento('INFO', `API Segura de la Clinica iniciada en http://localhost:${PORT}`);
});
