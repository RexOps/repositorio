use strict;
use warnings;

use File::Path 'make_path';
use File::Spec;
use File::Temp 'tempdir';
use JSON::XS qw(decode_json encode_json);
use Log::Dispatch;
use Test::More;
use Rex::Repositorio;
use Rex::Repositorio::Repository_Factory;

my $tmp = tempdir(CLEANUP => 1);
my $bin = File::Spec->catdir($tmp, 'bin');
my $root = File::Spec->catdir($tmp, 'repos');
make_path($bin, "$root/head/yum-repo/repodata", "$root/head/apt-repo/dists/stable");

open my $repomd, '>', "$root/head/yum-repo/repodata/repomd.xml" or die $!;
print {$repomd} "<repomd/>\n";
close $repomd or die $!;

open my $createrepo_stub, '>', "$bin/createrepo" or die $!;
print {$createrepo_stub} "#!/bin/sh\nexit 0\n";
close $createrepo_stub or die $!;
chmod 0755, "$bin/createrepo" or die $!;

open my $apt_stub, '>', "$bin/apt-ftparchive" or die $!;
print {$apt_stub} <<'SH';
#!/bin/sh
if [ "$1" = release ]; then
  printf 'Suite: stable\n'
fi
exit 0
SH
close $apt_stub or die $!;
chmod 0755, "$bin/apt-ftparchive" or die $!;

my $argv_log = File::Spec->catfile($tmp, 'gpg-argv.jsonl');
my $pass_log = File::Spec->catfile($tmp, 'gpg-pass.txt');
my $gpg_stub = File::Spec->catfile($tmp, 'gpg-stub.pl');
open my $gpg_fh, '>', $gpg_stub or die $!;
print {$gpg_fh} <<'PERL';
#!perl
use strict;
use warnings;
use JSON::XS qw(encode_json);

my $argv_log = $ENV{TEST_GPG_ARGV_LOG} or die "missing TEST_GPG_ARGV_LOG";
my $pass_log = $ENV{TEST_GPG_PASS_LOG} or die "missing TEST_GPG_PASS_LOG";

open my $afh, '>>', $argv_log or die $!;
print {$afh} encode_json(\@ARGV) . "\n";
close $afh or die $!;

my ($pass_fd, $out_file, $detach_target, $is_export);
for (my $i = 0; $i < @ARGV; $i++) {
  if ($ARGV[$i] eq '--passphrase-fd' && $i + 1 < @ARGV) {
    $pass_fd = $ARGV[++$i];
  } elsif (($ARGV[$i] eq '-bao' || $ARGV[$i] eq '--output') && $i + 1 < @ARGV) {
    $out_file = $ARGV[++$i];
  } elsif ($ARGV[$i] eq '--detach-sign' && $i + 1 < @ARGV) {
    $detach_target = $ARGV[++$i];
  } elsif ($ARGV[$i] eq '--export') {
    $is_export = 1;
  }
}

if (defined $pass_fd) {
  open my $pfh, '<&=' . $pass_fd or die "cannot open passphrase-fd $pass_fd: $!";
  local $/;
  my $secret = <$pfh> // '';
  close $pfh;
  open my $out, '>', $pass_log or die $!;
  binmode $out;
  print {$out} $secret;
  close $out or die $!;
}

if ($ENV{TEST_GPG_FAIL}) {
  print STDERR "gpg stub failure\n";
  exit 1;
}

if ($out_file) {
  open my $ofh, '>', $out_file or die $!;
  print {$ofh} ($is_export ? "PUBKEY\n" : "SIG\n");
  close $ofh or die $!;
} elsif ($detach_target) {
  open my $ofh, '>', "$detach_target.asc" or die $!;
  print {$ofh} "SIG\n";
  close $ofh or die $!;
}
exit 0;
PERL
close $gpg_fh or die $!;
chmod 0755, $gpg_stub or die $!;

# Wrapper invoking perl on gpg-stub.pl so exec finds a clean binary regardless of shebang.
my $gpg_exec = File::Spec->catfile($bin, 'gpg-double');
open my $wrap_fh, '>', $gpg_exec or die $!;
print {$wrap_fh} "#!/bin/sh\nexec $^X $gpg_stub \"\$@\"\n";
close $wrap_fh or die $!;
chmod 0755, $gpg_exec or die $!;

local $ENV{PATH} = "$bin:$ENV{PATH}";
local $ENV{REPOSITORIO_GPG} = $gpg_exec;
local $ENV{TEST_GPG_ARGV_LOG} = $argv_log;
local $ENV{TEST_GPG_PASS_LOG} = $pass_log;

my $logger = Log::Dispatch->new(outputs => [['Screen', min_level => 'error', stderr => 1]]);

sub read_file_raw {
  my ($path) = @_;
  open my $fh, '<:raw', $path or die "Cannot read $path: $!";
  local $/;
  return <$fh>;
}

subtest 'Yum GPG signing handles apostrophe passphrase via private FD' => sub {
  my $pass = q{yum'secret$pass"with`quotes};
  unlink $argv_log, $pass_log;
  my $config = {
    RepositoryRoot => $root,
    TagStyle       => 'TopDir',
    Repository     => {
      'yum-repo' => {
        type => 'Yum',
        local => 'yum-repo',
        gpg => { key => 'ABCD1234', password => $pass },
      },
    },
  };
  my $app = Rex::Repositorio->new(config => $config, logger => $logger);
  my $repo = Rex::Repositorio::Repository_Factory->create(
    type    => 'Yum',
    options => { app => $app, repo => { name => 'yum-repo', %{ $config->{Repository}{'yum-repo'} } } },
  );
  $repo->_run_createrepo;

  ok(-f "$root/head/yum-repo/repodata/repomd.xml.asc", 'Yum signature file created');
  ok(-f "$root/head/yum-repo/yum-repo.asc", 'Yum public key exported');
  is(read_file_raw($pass_log), $pass, 'Yum passphrase delivered verbatim over passphrase-fd');
  my $argv_text = read_file_raw($argv_log);
  unlike($argv_text, qr/\Q$pass\E/, 'Yum passphrase never appears in gpg arguments');
  unlike($argv_text, qr/--passphrase(?!-fd)/, 'Yum does not pass --passphrase CLI flag');
};

subtest 'Apt GPG signing handles apostrophe passphrase via private FD' => sub {
  my $pass = q{apt'secret$pass"line};
  unlink $argv_log, $pass_log;
  my $config = {
    RepositoryRoot => $root,
    TagStyle       => 'TopDir',
    Repository     => {
      'apt-repo' => {
        type => 'Apt',
        local => 'apt-repo',
        dist => 'stable',
        arch => 'amd64',
        component => 'main',
        gpg => { key => 'EFGH5678', password => $pass },
      },
    },
  };
  my $app = Rex::Repositorio->new(config => $config, logger => $logger);
  my $repo = Rex::Repositorio::Repository_Factory->create(
    type    => 'Apt',
    options => { app => $app, repo => { name => 'apt-repo', %{ $config->{Repository}{'apt-repo'} } } },
  );
  $repo->_run_ftp_archive;

  ok(-f "$root/head/apt-repo/dists/stable/Release.gpg", 'Apt signature file created');
  ok(-f "$root/head/apt-repo/apt-repo.asc", 'Apt public key exported');
  is(read_file_raw($pass_log), $pass, 'Apt passphrase delivered verbatim over passphrase-fd');
  my $argv_text = read_file_raw($argv_log);
  unlike($argv_text, qr/\Q$pass\E/, 'Apt passphrase never appears in gpg arguments');
  unlike($argv_text, qr/--passphrase(?!-fd)/, 'Apt does not pass --passphrase CLI flag');
};

subtest 'GPG failures do not leak passphrase into diagnostic output' => sub {
  local $ENV{TEST_GPG_FAIL} = 1;
  my $secret = q{top'secret-do-not-leak};
  my $config = {
    RepositoryRoot => $root,
    TagStyle       => 'TopDir',
    Repository     => {
      'yum-repo' => { type => 'Yum', local => 'yum-repo', gpg => { key => 'ABCD1234', password => $secret } },
      'apt-repo' => { type => 'Apt', local => 'apt-repo', dist => 'stable', arch => 'amd64', component => 'main', gpg => { key => 'EFGH5678', password => $secret } },
    },
  };
  my $app = Rex::Repositorio->new(config => $config, logger => $logger);
  for my $type (qw(Yum Apt)) {
    my $name = lc($type) . '-repo';
    my $repo = Rex::Repositorio::Repository_Factory->create(
      type    => $type,
      options => { app => $app, repo => { name => $name, %{ $config->{Repository}{$name} } } },
    );
    eval { $type eq 'Yum' ? $repo->_run_createrepo : $repo->_run_ftp_archive };
    my $err = $@;
    ok(length($err), "$type signing failure throws an error");
    unlike($err, qr/\Q$secret\E/, "$type error message does not contain passphrase");
  }
};

done_testing();
