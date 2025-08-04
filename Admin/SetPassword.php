<?php
require_once('../Includes/config.php');

$showForm = true;
$message = "";
$alertType = "danger";

// Check token and resident_id
if (isset($_GET['resident_id']) && isset($_GET['token'])) {
  $resident_id = $_GET['resident_id'];
  $token = $_GET['token'];

  $stmt = $conn->prepare("SELECT * FROM password_resets WHERE Token = ? AND Resident_ID = ? AND Token_expiry > NOW()");
  $stmt->bind_param("si", $token, $resident_id);
  $stmt->execute();
  $result = $stmt->get_result();

  if ($result->num_rows == 0) {
      $message = "Invalid or expired token!";
      $showForm = false;
  }
} else {
  $message = "Missing token or resident ID!";
  $showForm = false;
}

// Process form submission
if ($_SERVER['REQUEST_METHOD'] == 'POST' && $showForm) {
    $Pass = htmlspecialchars($_POST['InputPassword1']);
    $ConfirmPass = htmlspecialchars($_POST['InputPassword2']);

    if ($Pass !== $ConfirmPass) {
        $message = "Passwords do not match!";
    } else {
        // Password strength check
        $uppercase = preg_match('@[A-Z]@', $Pass);
        $lowercase = preg_match('@[a-z]@', $Pass);
        $number = preg_match('@[0-9]@', $Pass);
        $specialChars = preg_match('@[^\w]@', $Pass);

        if (strlen($Pass) < 8 || !$uppercase || !$lowercase || !$number || !$specialChars) {
            $message = "Password must be at least 8 characters and include uppercase, lowercase, number, and special character.";
        } else {
            $hashedPass = password_hash($Pass, PASSWORD_DEFAULT);
            $stmt = $conn->prepare("UPDATE residents SET Password = ? WHERE Resident_ID = ?");
            $stmt->bind_param("si", $hashedPass, $resident_id);

            if ($stmt->execute()) {
                $message = "Your password has been updated successfully!";
                $alertType = "success";
                $showForm = false;
            } else {
                $message = "Technical error. Password was not updated.";
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Set Password</title>
    <link rel="stylesheet" href="https://stackpath.bootstrapcdn.com/bootstrap/4.5.2/css/bootstrap.min.css">
</head>
<body>
<div class="container mt-5">
    <div class="row">
        <div class="col-md-6 offset-md-3">
            <?php if (!empty($message)): ?>
                <div class="alert alert-<?= $alertType ?> alert-dismissible fade show" role="alert">
                    <strong><?= ucfirst($alertType) ?>!</strong> <?= $message ?>
                    <button type="button" class="close" data-dismiss="alert" aria-label="Close">
                        <span aria-hidden="true">&times;</span>
                    </button>
                </div>
            <?php endif; ?>

            <?php if ($showForm): ?>
                <h2 class="text-center">Set Password</h2>
                <form method="POST" action="<?= htmlspecialchars($_SERVER["PHP_SELF"] . "?token=" . urlencode($token) . "&resident_id=" . urlencode($resident_id)); ?>">
                    <div class="form-group">
                        <label for="InputPassword1">New Password</label>
                        <input type="password" class="form-control" id="InputPassword1" name="InputPassword1" required>
                        <small class="form-text text-muted">
                            At least 8 characters, including uppercase, lowercase, number, and special character.
                        </small>
                    </div>
                    <div class="form-group">
                        <label for="InputPassword2">Confirm Password</label>
                        <input type="password" class="form-control" id="InputPassword2" name="InputPassword2" required>
                    </div>
                    <button type="submit" class="btn btn-primary">Reset Password</button>
                </form>
            <?php endif; ?>
        </div>
    </div>
</div>
</body>
</html>
