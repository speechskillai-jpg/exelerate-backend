<?php
header("Content-Type: application/json; charset=UTF-8");

require_once __DIR__ . "/../config/db.php";

function respond(int $status, array $data) {
    http_response_code($status);
    echo json_encode($data);
    exit;
}

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
    respond(405, ["success" => false, "message" => "Method not allowed"]);
}

$input = json_decode(file_get_contents("php://input"), true);
if (!is_array($input)) {
    respond(400, ["success" => false, "message" => "Invalid JSON body"]);
}

/* ================= REQUIRED FIELDS ================= */
$required = ["first_name", "last_name", "email", "role"];
foreach ($required as $field) {
    if (empty($input[$field])) {
        respond(400, ["success" => false, "message" => "Missing field: $field"]);
    }
}

$first_name = trim($input["first_name"]);
$last_name  = trim($input["last_name"]);
$email      = trim($input["email"]);
$role       = $input["role"];

/* ================= VALIDATIONS ================= */

// Email
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    respond(400, ["success" => false, "message" => "Invalid email format"]);
}

// Role
$allowedRoles = ["administrator", "principal", "teacher", "student"];
if (!in_array($role, $allowedRoles, true)) {
    respond(400, ["success" => false, "message" => "Invalid role"]);
}

/* ================= OPTIONAL FIELDS ================= */

$password        = $input["password"] ?? null;
$class           = $input["class"] ?? null;
$auth_user_id    = $input["auth_user_id"] ?? null;
$organisation_id = isset($input["organisation_id"]) ? (int)$input["organisation_id"] : null;

// Validate class JSON
$classJson = null;
if ($class !== null) {
    if (!is_array($class)) {
        respond(400, ["success" => false, "message" => "class must be a JSON array"]);
    }
    $classJson = json_encode($class, JSON_UNESCAPED_UNICODE);
}

// Hash password ONLY if provided
$hashedPassword = null;
if (!empty($password)) {
    $hashedPassword = password_hash($password, PASSWORD_BCRYPT);
}

/* ================= DATABASE ================= */
try {
    // Check duplicate email
    $stmt = $pdo->prepare("SELECT id FROM users WHERE email = ? LIMIT 1");
    $stmt->execute([$email]);
    if ($stmt->fetch()) {
        respond(409, ["success" => false, "message" => "Email already registered"]);
    }

    // Insert user
    $stmt = $pdo->prepare("
        INSERT INTO users
        (first_name, last_name, email, password, role, class, auth_user_id, organisation_id)
        VALUES
        (:first_name, :last_name, :email, :password, :role, :class, :auth_user_id, :organisation_id)
    ");

    $stmt->execute([
        ":first_name"      => $first_name,
        ":last_name"       => $last_name,
        ":email"           => $email,
        ":password"        => $hashedPassword,
        ":role"            => $role,
        ":class"           => $classJson,
        ":auth_user_id"    => $auth_user_id,
        ":organisation_id" => $organisation_id
    ]);

    respond(201, [
        "success" => true,
        "message" => "User registered successfully"
    ]);

} catch (PDOException $e) {
    respond(500, ["success" => false, "message" => "Database error"]);
}
