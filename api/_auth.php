<?php
require_once __DIR__ . "/config/database.php";

function respond(int $status, array $data): void {
  http_response_code($status);
  header("Content-Type: application/json; charset=UTF-8");
  echo json_encode($data);
  exit;
}

function readJsonBody(): array {
  $input = json_decode(file_get_contents("php://input"), true);
  if (!is_array($input)) respond(400, ["success"=>false, "message"=>"Invalid JSON body"]);
  return $input;
}

function getBearerToken(): ?string {
  $headers = function_exists("getallheaders") ? getallheaders() : [];
  $auth = $headers["Authorization"] ?? $headers["authorization"] ?? null;
  if (!$auth) return null;
  if (preg_match('/Bearer\s(\S+)/', $auth, $m)) return $m[1];
  return null;
}

function hashToken(string $token): string {
  return hash("sha256", $token);
}

function requireAuth(PDO $pdo): array {
  $token = getBearerToken();
  if (!$token) respond(401, ["success"=>false, "message"=>"Missing Authorization: Bearer <token>"]);

  $tokenHash = hashToken($token);

  $stmt = $pdo->prepare("
    SELECT
      t.user_id,
      t.expires_at,
      u.id,
      u.first_name,
      u.last_name,
      u.email,
      u.role,
      u.organisation_id,
      u.class,
      u.is_active,
      u.created_at
    FROM api_tokens t
    JOIN users u ON u.id = t.user_id
    WHERE t.token_hash = ?
    LIMIT 1
  ");
  $stmt->execute([$tokenHash]);
  $row = $stmt->fetch();

  if (!$row) respond(401, ["success"=>false, "message"=>"Invalid token"]);

  if ((int)$row["is_active"] !== 1) {
    respond(401, ["success"=>false, "message"=>"Account disabled"]);
  }

  if (empty($row["expires_at"]) || strtotime($row["expires_at"]) < time()) {
    respond(401, ["success"=>false, "message"=>"Token expired"]);
  }

  return [
    "id" => (int)$row["id"],
    "first_name" => $row["first_name"],
    "last_name" => $row["last_name"],
    "email" => $row["email"],
    "role" => $row["role"],
    "organisation_id" => $row["organisation_id"] !== null ? (int)$row["organisation_id"] : null,
    "class" => $row["class"],
    "is_active" => (int)$row["is_active"],
    "created_at" => $row["created_at"]
  ];
}

function requireRole(array $user, array $allowedRoles): void {
  if (!in_array($user["role"], $allowedRoles, true)) {
    respond(403, ["success"=>false, "message"=>"Forbidden"]);
  }
}
