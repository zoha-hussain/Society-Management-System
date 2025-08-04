<?php
use PHPUnit\Framework\TestCase;

require_once 'Testing.php';

class PasswordUtilsTest extends TestCase {

    public function testStrongPasswordValid() {
        $this->assertTrue(isStrongPassword('Strong@123'));
    }

    public function testPasswordTooShort() {
        $this->assertFalse(isStrongPassword('S@1a'));
    }

    public function testPasswordMissingUppercase() {
        $this->assertFalse(isStrongPassword('weak@123'));
    }

    public function testPasswordMissingLowercase() {
        $this->assertFalse(isStrongPassword('WEAK@123'));
    }

    public function testPasswordMissingNumber() {
        $this->assertFalse(isStrongPassword('Weak@Pass'));
    }

    public function testPasswordMissingSpecialChar() {
        $this->assertFalse(isStrongPassword('Weak1234'));
    }

    public function testPasswordWithSpaces() {
        $this->assertTrue(isStrongPassword('My Pass@123')); // Valid
    }

    public function testPasswordWithXSSInjection() {
        $this->assertFalse(isStrongPassword('<script>'));
    }
}
