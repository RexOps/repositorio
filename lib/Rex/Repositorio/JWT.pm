package Rex::Repositorio::JWT;

use strict;
use warnings;
use Digest::SHA qw(hmac_sha256);
use JSON::XS ();
use MIME::Base64 qw(decode_base64url encode_base64url);
use Mojo::Util qw(secure_compare);
use Scalar::Util qw(looks_like_number);
use Try::Tiny;

# VERSION

use constant {
  ISSUER           => 'repositorio',
  MAX_TOKEN_BYTES  => 4096,
  MIN_SECRET_BYTES => 32,
};

my %VALID_SCOPES = (
  admin          => 1,
  repository     => 1,
  infrastructure => 1,
);

my $JSON = JSON::XS->new->utf8->canonical;

sub encode {
  my ($class, $claims, $secret) = @_;
  die 'JWT secret must be at least ' . MIN_SECRET_BYTES . " bytes\n"
    unless defined $secret && !ref($secret) && length($secret) >= MIN_SECRET_BYTES;
  die "JWT claims must be a hash reference\n" unless ref($claims) eq 'HASH';

  my %payload = %$claims;
  $payload{iss} //= ISSUER;

  die "Invalid JWT issuer\n" unless defined $payload{iss} && !ref($payload{iss}) && $payload{iss} eq ISSUER;
  die "Invalid JWT subject\n" unless defined $payload{sub} && !ref($payload{sub}) && length($payload{sub});
  die "Invalid JWT ID\n" unless defined $payload{jti} && !ref($payload{jti}) && $payload{jti} =~ /\A[0-9a-f]{32}\z/;
  die "Invalid JWT scope\n" unless defined $payload{scope} && !ref($payload{scope}) && $VALID_SCOPES{$payload{scope}};
  die "Invalid JWT issued-at timestamp\n" unless _is_epoch($payload{iat});
  die "Invalid JWT expiration timestamp\n" unless _is_epoch($payload{exp}) && $payload{exp} > $payload{iat};
  die "Invalid JWT not-before timestamp\n" if exists($payload{nbf}) && !_is_epoch($payload{nbf});

  my $header_b64  = encode_base64url($JSON->encode({alg => 'HS256', typ => 'JWT'}));
  my $payload_b64 = encode_base64url($JSON->encode(\%payload));
  my $signing_input = "$header_b64.$payload_b64";
  my $sig_b64 = encode_base64url(hmac_sha256($signing_input, $secret));
  return "$signing_input.$sig_b64";
}

sub decode {
  my ($class, $token, $secret, %opts) = @_;
  return unless defined $secret && !ref($secret) && length($secret) >= MIN_SECRET_BYTES;
  return unless defined $token && !ref($token) && length($token) && length($token) <= MAX_TOKEN_BYTES;
  return unless $token =~ /\A([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\z/;

  my ($header_b64, $payload_b64, $sig_b64) = ($1, $2, $3);
  my $expected_sig = encode_base64url(hmac_sha256("$header_b64.$payload_b64", $secret));
  return unless secure_compare($sig_b64, $expected_sig);

  my $header = try { $JSON->decode(decode_base64url($header_b64)) };
  return unless ref($header) eq 'HASH';
  return unless defined($header->{alg}) && !ref($header->{alg}) && $header->{alg} eq 'HS256';
  return if defined($header->{typ}) && (ref($header->{typ}) || $header->{typ} ne 'JWT');

  my $payload = try { $JSON->decode(decode_base64url($payload_b64)) };
  return unless ref($payload) eq 'HASH';
  return unless defined($payload->{iss}) && !ref($payload->{iss}) && $payload->{iss} eq ISSUER;
  return unless defined($payload->{sub}) && !ref($payload->{sub}) && length($payload->{sub});
  return unless defined($payload->{jti}) && !ref($payload->{jti}) && $payload->{jti} =~ /\A[0-9a-f]{32}\z/;
  return unless defined($payload->{scope}) && !ref($payload->{scope}) && $VALID_SCOPES{$payload->{scope}};

  my $now = exists $opts{now} ? $opts{now} : time;
  return unless _is_epoch($now);
  return unless _is_epoch($payload->{exp}) && $payload->{exp} > $now;
  return if exists($payload->{nbf}) && (!_is_epoch($payload->{nbf}) || $payload->{nbf} > $now);
  return if exists($payload->{iat}) && !_is_epoch($payload->{iat});

  return $payload;
}

sub _is_epoch {
  my ($value) = @_;
  return defined($value) && !ref($value) && looks_like_number($value) && $value >= 0;
}

1;
