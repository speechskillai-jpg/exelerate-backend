<?php
require_once __DIR__ . "/../_auth.php";

$user = requireAuth($pdo);

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
  respond(405, ["success" => false, "message" => "Method not allowed"]);
}

// Get Bearer token from header
$token = getBearerToken();
if (!$token) {
  respond(401, ["success" => false, "message" => "Missing Authorization token"]);
}

$tokenHash = hashToken($token);

// Delete only this token (logout current session)
$stmt = $pdo->prepare("DELETE FROM api_tokens WHERE token_hash = ?");
$stmt->execute([$tokenHash]);

respond(200, [
  "success" => true,
  "message" => "Logged out successfully"
]);
