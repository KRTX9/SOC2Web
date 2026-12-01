from rest_framework import serializers
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.validators import UnicodeUsernameValidator
from django.core.exceptions import ValidationError as DjangoValidationError
User = get_user_model()

# Argon2 hashes the full input, so unbounded passwords are a CPU DoS vector.
# 128 is well above any passphrase a password manager generates by default.
MAX_PASSWORD_LENGTH = 128


class UserSerializer(serializers.ModelSerializer):
    """Serializer for User model - Authentication only"""
    
    class Meta:
        model = User
        fields = [
            'id', 'username', 'email', 'first_name', 'last_name',
            'is_verified', 'mfa_enabled', 'created_at'
        ]
        read_only_fields = ['id', 'is_verified', 'mfa_enabled', 'created_at']


def _validate_password_for(password, user):
    """Run AUTH_PASSWORD_VALIDATORS with user context, so similarity to the
    username / email / name is rejected (field-level validators get no user)."""
    try:
        validate_password(password, user=user)
    except DjangoValidationError as e:
        raise serializers.ValidationError(list(e.messages))
    return password


class RegisterSerializer(serializers.ModelSerializer):
    """Serializer for user registration"""
    
    password = serializers.CharField(write_only=True, required=True, max_length=MAX_PASSWORD_LENGTH)
    password_confirm = serializers.CharField(write_only=True, required=True, max_length=MAX_PASSWORD_LENGTH)
    
    class Meta:
        model = User
        fields = [
            'username', 'email', 'password', 'password_confirm',
            'first_name', 'last_name'
        ]
        # No uniqueness validators: their errors ("A user with that username
        # already exists") reveal accounts. The register view answers
        # conflicts with one generic message instead.
        extra_kwargs = {
            'username': {'validators': [UnicodeUsernameValidator()]},
            'email': {'validators': []},
        }
    
    def validate(self, attrs):
        if attrs['password'] != attrs['password_confirm']:
            raise serializers.ValidationError(
                {"password": "Password fields didn't match."}
            )
        candidate = User(
            username=attrs.get('username', ''), email=attrs.get('email', ''),
            first_name=attrs.get('first_name', ''), last_name=attrs.get('last_name', ''),
        )
        try:
            _validate_password_for(attrs['password'], candidate)
        except serializers.ValidationError as e:
            raise serializers.ValidationError({'password': e.detail})
        return attrs
    
    def create(self, validated_data):
        validated_data.pop('password_confirm')
        user = User.objects.create_user(**validated_data)
        return user


class LoginSerializer(serializers.Serializer):
    """Serializer for user login"""
    
    email = serializers.EmailField()
    password = serializers.CharField(write_only=True, max_length=MAX_PASSWORD_LENGTH)


class PasswordResetRequestSerializer(serializers.Serializer):
    """Serializer for password reset request"""
    
    email = serializers.EmailField()


class PasswordResetVerifySerializer(serializers.Serializer):
    """Serializer for password reset verification"""
    
    email = serializers.EmailField()
    otp = serializers.CharField(max_length=6)
    new_password = serializers.CharField(write_only=True, max_length=MAX_PASSWORD_LENGTH)

    def validate(self, attrs):
        # Compare against the submitted email only (not the stored account), so
        # the validation result is the same whether or not the account exists.
        try:
            _validate_password_for(attrs['new_password'], User(email=attrs['email']))
        except serializers.ValidationError as e:
            raise serializers.ValidationError({'new_password': e.detail})
        return attrs

class PasswordChangeSerializer(serializers.Serializer):
    """Serializer for password change"""
    
    old_password = serializers.CharField(write_only=True, max_length=MAX_PASSWORD_LENGTH)
    new_password = serializers.CharField(write_only=True, max_length=MAX_PASSWORD_LENGTH)

    def validate_new_password(self, value):
        """Pass the signed-in user (context['user']) so similarity checks apply."""
        return _validate_password_for(value, self.context.get('user'))

class MFAVerifySerializer(serializers.Serializer):
    """Serializer for MFA code verification during login.
    
    Uses a server-issued challenge token (not email) to bind the MFA step
    to a prior successful password check, preventing MFA-only login bypass.
    """
    
    mfa_token = serializers.CharField(max_length=64)
    mfa_code = serializers.CharField(max_length=6, min_length=6)
