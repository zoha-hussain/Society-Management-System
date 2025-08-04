public function testAllFieldsEmpty()
{
    $_POST['old_password'] = '';
    $_POST['new_password'] = '';
    $_POST['confirm_password'] = '';

    ob_start();
    require 'change_password.php';  // Path to your change password PHP script
    $output = ob_get_clean();
    $this->assertStringContainsString('All fields are required.', $output);
}


