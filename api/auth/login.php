<?php

require_once __DIR__ . "/../_auth.php";

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
  respond(405, ["success" => false, "message" => "Method not allowed"]);
}

$in = readJsonBody();

$email = isset($in["email"]) ? trim((string)$in["email"]) : "";
$password = isset($in["password"]) ? (string)$in["password"] : "";

if ($email === "" || $password === "") {
  respond(400, ["success" => false, "message" => "email and password are required"]);
}

if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
  respond(400, ["success" => false, "message" => "Invalid email format"]);
}

// Only active users can login + must have password set
$stmt = $pdo->prepare("
  SELECT
    id, first_name, last_name, email, password, role, class, organisation_id, created_at
  FROM users
  WHERE email = ? AND is_active = 1
  LIMIT 1
");
$stmt->execute([$email]);
$user = $stmt->fetch();

if (!$user) {
  respond(401, ["success" => false, "message" => "Invalid credentials"]);
}

// If password is not set yet (still onboarding)
if (empty($user["password"])) {
  respond(403, [
    "success" => false,
    "message" => "Password not set yet. Please use the password setup link sent to your email."
  ]);
}

if (!password_verify($password, $user["password"])) {
  respond(401, ["success" => false, "message" => "Invalid credentials"]);
}

// Create API token (7 days expiry)
$token = bin2hex(random_bytes(32));
$tokenHash = hashToken($token);

$ins = $pdo->prepare("
  INSERT INTO api_tokens (user_id, token_hash, created_at, expires_at)
  VALUES (?, ?, NOW(), DATE_ADD(NOW(), INTERVAL 7 DAY))
");
$ins->execute([(int)$user["id"], $tokenHash]);

// Decode class JSON
$class = null;
if (!empty($user["class"])) {
  $decoded = json_decode($user["class"], true);
  if (json_last_error() === JSON_ERROR_NONE) {
    $class = $decoded;
  }
}

respond(200, [
  "success" => true,
  "message" => "Login successful",
  "data" => [
    "token" => $token,
    "user" => [
      "id" => (int)$user["id"],
      "first_name" => $user["first_name"],
      "last_name" => $user["last_name"],
      "email" => $user["email"],
      "role" => $user["role"],
      "organisation_id" => $user["organisation_id"] !== null ? (int)$user["organisation_id"] : null,
      "class" => $class,
      "created_at" => $user["created_at"]
    ]
  ]
]);
