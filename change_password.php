<?php
require_once("Includes/config.php");
session_start();

// Check if the user is logged in
if (!isset($_SESSION['logged']) || $_SESSION['logged'] !== true) {
    echo 'You must be logged in to change your password.';
    exit();
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $old_password = $_POST['old_password'] ?? '';
    $new_password = $_POST['new_password'] ?? '';
    $confirm_password = $_POST['confirm_password'] ?? '';

    // Validate input
    if (empty($old_password) || empty($new_password) || empty($confirm_password)) {
        echo 'All fields are required.';
        exit();
    }
    if ($new_password !== $confirm_password) {
        echo 'New password and confirm password do not match.';
        exit();
    }

    // Validate password strength
    $uppercase = preg_match('@[A-Z]@', $new_password);
    $lowercase = preg_match('@[a-z]@', $new_password);
    $number    = preg_match('@[0-9]@', $new_password);
    $specialChars = preg_match('@[^\w]@', $new_password);

    if(strlen($new_password) < 8 || !$uppercase || !$lowercase || !$number || !$specialChars) {
        echo 'Password must be at least 8 characters long and include an uppercase letter, lowercase letter, number, and special character.';
        exit();
    }

    // Determine user type
    if (isset($_SESSION['Resident_ID'])) {
        $user_id = $_SESSION['Resident_ID'];
        $table = 'residents';
        $id_column = 'Resident_ID';
    } elseif (isset($_SESSION['Employee_ID'])) {
        $user_id = $_SESSION['Employee_ID'];
        $table = 'Employees';
        $id_column = 'Employee_ID';
    } else {
        echo 'Error: No user ID found in session.';
        exit();
    }

    // Check old password
    $query = "SELECT Password FROM $table WHERE $id_column = ?";
    $stmt = mysqli_prepare($conn, $query);
    mysqli_stmt_bind_param($stmt, 'i', $user_id);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);

    if (mysqli_num_rows($result) === 1) {
        $row = mysqli_fetch_assoc($result);

        // Verify the old password (hashed)
        if (password_verify($old_password, $row['Password'])) {
            // Hash the new password
            $hashed_password = password_hash($new_password, PASSWORD_DEFAULT);

            // Update the password in the database
            $update_query = "UPDATE $table SET Password = ? WHERE $id_column = ?";
            $update_stmt = mysqli_prepare($conn, $update_query);
            mysqli_stmt_bind_param($update_stmt, 'si', $hashed_password, $user_id);

            if (mysqli_stmt_execute($update_stmt)) {
                echo 'Password changed successfully.';
            } else {
                echo 'Error updating password. Please try again.';
            }
        } else {
            echo 'Old password is incorrect.';
        }
    } else {
        echo 'User not found.';
    }
}
?>


<?php
require_once("Includes/config.php");
session_start();

// Functions for password change logic
function validateInput($old_password, $new_password, $confirm_password) {
    if (empty($old_password) || empty($new_password) || empty($confirm_password)) {
        return 'All fields are required.';
    }

    if ($new_password !== $confirm_password) {
        return 'New password and confirm password do not match.';
    }

    return null;
}

function checkOldPassword($conn, $user_id, $table, $id_column, $old_password) {
    $query = "SELECT Password FROM $table WHERE $id_column = ?";
    $stmt = mysqli_prepare($conn, $query);
    mysqli_stmt_bind_param($stmt, 'i', $user_id);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);

    if (mysqli_num_rows($result) === 1) {
        $row = mysqli_fetch_assoc($result);

        return $old_password === $row['Password'];
    }

    return false;  // Return false if no user is found
}

function updatePassword($conn, $user_id, $new_password, $table, $id_column) {
    $update_query = "UPDATE $table SET Password = ? WHERE $id_column = ?";
    $update_stmt = mysqli_prepare($conn, $update_query);
    mysqli_stmt_bind_param($update_stmt, 'si', $new_password, $user_id);

    return mysqli_stmt_execute($update_stmt);
}

// Test the functions directly within this file
function testFunctions() {
    // Example test case data
    $old_password = 'oldPassword123';
    $new_password = 'newPassword@123';
    $confirm_password = 'newPassword@123';
    $user_id = 1;  // Example user ID
    $table = 'residents';
    $id_column = 'Resident_ID';

    // Validate input test
    $validation_error = validateInput($old_password, $new_password, $confirm_password);
    echo "Validation error: $validation_error\n";

    // Check old password test
    $old_password_correct = checkOldPassword($GLOBALS['conn'], $user_id, $table, $id_column, $old_password);
    echo "Old password correct: " . ($old_password_correct ? "Yes" : "No") . "\n";

    // Update password test (this would normally happen after validation)
    $password_update_success = updatePassword($GLOBALS['conn'], $user_id, $new_password, $table, $id_column);
    echo "Password updated: " . ($password_update_success ? "Yes" : "No") . "\n";
}

// Only run tests if this script is executed directly (for testing purposes)
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $_SESSION['pageLoaded'] = true;
    $old_password = $_POST['old_password'] ?? '';
    $new_password = $_POST['new_password'] ?? '';
    $confirm_password = $_POST['confirm_password'] ?? '';

    // Validate input
    $validation_error = validateInput($old_password, $new_password, $confirm_password);
    if ($validation_error) {
        echo $validation_error;
        exit();
    }

    // Determine user type and check old password
    if (isset($_SESSION['Resident_ID'])) {
        $user_id = $_SESSION['Resident_ID'];
        $table = 'residents';
        $id_column = 'Resident_ID';
    } elseif (isset($_SESSION['Employee_ID'])) {
        $user_id = $_SESSION['Employee_ID'];
        $table = 'Employees';
        $id_column = 'Employee_ID';
    } else {
        echo 'Error: No user ID found in session.';
        exit();
    }

    // Check old password
    if (checkOldPassword($GLOBALS['conn'], $user_id, $table, $id_column, $old_password)) {
        // Update password in database
        if (updatePassword($GLOBALS['conn'], $user_id, $new_password, $table, $id_column)) {
            echo 'Password changed successfully.';
        } else {
            echo 'Error updating password. Please try again.';
        }
    } else {
        echo 'Old password is incorrect.';
    }
}

// Run the test cases (for testing purposes only)
if ($_GET['test'] == 'run') {
    testFunctions();
}

?>
