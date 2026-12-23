#!/usr/bin/perl
# Record what the real razor-agents 2.85 programs send, for TestWireTranscripts.
# Each scenario runs razor-check, razor-report, razor-revoke or razor-admin against
# a scripted server on 127.0.0.1:2703 and writes the whole session to wire/<name>.txt:
#
#   op, mail, sig, exit   what was run (sig: engine, signature, ep4), and the exit code (check: 0 = listed)
#   < "..."               bytes from the server
#   > "..."               bytes from the client (Go string syntax)
#
# Run from this directory in a container without network. The deHTMLxs C module must
# be built in the source tree (perl Makefile.PL && make):
#
#   RAZOR_SRC=/path/to/razor-agents-2.85 perl gen_wire.pl
use strict;
use warnings;
use Cwd qw(abs_path);
use File::Temp qw(tempdir);
use IO::Socket::INET;
use POSIX ();

my $src = $ENV{RAZOR_SRC} || die "set RAZOR_SRC to the razor-agents-2.85 source\n";
my $here = abs_path('.');
my @inc = ("$here/shim", "$src/lib", map { "$src/Razor2-Preproc-deHTMLxs/blib/$_" } qw(lib arch));
unshift @INC, @inc;
require Razor2::String;

my $greet = "sn=C&srl=1&ep4=7542-10\r\n";
my $user  = [ user => 'me@example.com', pass => 'secret' ];

# state_reply has the layout of the live service: one setting per line.
sub state_reply {
    my ($se, %o) = @_;
    my %c = (sn => 'C', ac => 50, bql => 50, bqs => 128, dre => 8, se => $se, %o);
    return '-' . join('', map { "$_=$c{$_}\r\n" } sort keys %c) . ".\r\n";
}

# rows: the answers to the queries, in order; the last one repeats.
# Left out, because gazor differs on purpose:
# - a report with dre=8, where razor-report sends "ARRAY(0x...)" as the signature;
# - a check or revoke in which two parts share a signature, which gazor sends only once.
my @scenarios = (
    { name => 'check-listed', op => 'check', mail => 'plain.eml', state => state_reply('88'), rows => ['p=1&cf=100'] },
    { name => 'check-low-cf', op => 'check', mail => 'links.eml', state => state_reply('80'), rows => ['p=1&cf=10'] },
    { name => 'check-links',  op => 'check', mail => 'links.eml', state => state_reply('88'), rows => ['p=0'] },
    { name => 'check-small-batches', op => 'check', mail => 'links.eml', state => state_reply('88', bql => 1), rows => ['p=0'] },
    { name => 'check-multipart', op => 'check', mail => 'multipart.eml', state => state_reply('08'), rows => ['p=0', 'p=1&cf=90'] },
    { name => 'check-base64', op => 'check', mail => 'b64.eml', state => state_reply('88'), rows => ['p=0'] },
    { name => 'check-ask-version', op => 'check', mail => 'html.eml', state => state_reply('88'), rows => ['p=0'], greet => "sn=C&srl=1&ep4=7542-10&a=cg\r\n" },
    { name => 'check-sig-vr4', op => 'check', sig => '4 bacpeDLiLKa4x5mYC3WrJVjfRdIA 7542-10', state => state_reply('88'), rows => ['p=1&cf=100'] },
    { name => 'check-sig-vr8', op => 'check', sig => '8 LPyxX6Ghn5UA', state => state_reply('88'), rows => ['p=0'] },
    { name => 'report-known',  op => 'report', mail => 'links.eml', state => state_reply('88', dre => 4), rows => ['res=1'] },
    { name => 'report-wanted', op => 'report', mail => 'links.eml', state => state_reply('88', dre => 4), rows => ['err=230'] },
    { name => 'report-multipart', op => 'report', mail => 'multipart.eml', state => state_reply('88', dre => 4), rows => ['err=230'] },
    { name => 'report-long-headers', op => 'report', mail => 'longhdr.eml', state => state_reply('88', dre => 4), rows => ['err=230'] },
    { name => 'report-binary', op => 'report', mail => 'highbyte.eml', state => state_reply('88', dre => 4), rows => ['err=230'] },
    { name => 'revoke', op => 'revoke', mail => 'links.eml', state => state_reply('80'), rows => ['res=1'] },
    { name => 'revoke-multipart', op => 'revoke', mail => 'multipart.eml', state => state_reply('08', dre => 4), rows => ['res=1'] },
    { name => 'register', op => 'register', state => state_reply('88') },
);

sub q_go {
    my $s = shift;
    $s =~ s/([\\"])/\\$1/g;
    $s =~ s/\r/\\r/g;
    $s =~ s/\n/\\n/g;
    $s =~ s/([^ -~])/sprintf '\\x%02x', ord $1/ge;
    return "\"$s\"";
}

# read_msg reads one client message: a line, or a "-" batch up to its lone dot.
sub read_msg {
    my $c = shift;
    local $/ = "\n";
    my $msg = <$c>;
    return unless defined $msg;
    if ($msg =~ /^-/) {
        while ($msg !~ /\r\n\.\r\n\z/) {
            my $l = <$c>;
            last unless defined $l;
            $msg .= $l;
        }
    }
    return $msg;
}

sub answer {
    my ($sc, $msg, $rows) = @_;
    return $sc->{state} if $msg =~ /pm=state/;
    return "achal=0123456789abcdef0123456789abcdef01234567\r\n" if $msg =~ /^a=ai&/;
    return "res=1\r\n" if $msg =~ /^a=auth&/;
    return 'pass=secret&res=1&user=me%40example.com' . "\r\n" if $msg =~ /a=reg/;
    return "res=1\r\n" if $msg =~ /message=/;    # an upload
    (my $body = $msg) =~ s/\.\r\n\z//;
    my $n = $msg =~ /^-/ ? scalar @{ Razor2::String::from_batched_query($body) } : 1;
    my @r = map { @$rows > 1 ? shift @$rows : $rows->[0] } 1 .. $n;
    return $msg =~ /^-/ ? '-' . join('', map { "$_\r\n" } @r) . ".\r\n" : "$r[0]\r\n";
}

sub serve {
    my ($ln, $sc, $out) = @_;
    my @rows = @{ $sc->{rows} || [] };
    alarm 60;
    if (my $c = $ln->accept) {
        my $say = sub { print {$out} '< ', q_go($_[0]), "\n"; print {$c} $_[0]; $c->flush };
        $say->($sc->{greet} || $greet);
        while (defined(my $m = read_msg($c))) {
            print {$out} '> ', q_go($m), "\n";
            last if $m eq "a=q\r\n";
            next if $m =~ /^cn=/;    # not answered
            $say->(answer($sc, $m, \@rows));
        }
        close $c;
        $out->flush;
    }
}

mkdir 'wire';
for my $sc (@scenarios) {
    my $home = tempdir(CLEANUP => 1);
    if ($sc->{op} =~ /report|revoke/) {
        my %id = @$user;
        open my $f, '>', "$home/identity" or die $!;
        print {$f} "user = $id{user}\npass = $id{pass}\n";
        close $f;
    }
    my $ln = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 2703, Listen => 5, ReuseAddr => 1) or die "listen: $!";
    my $path = "wire/$sc->{name}.txt";
    open my $out, '>', $path or die $!;
    print {$out} "op $sc->{op}\n", map { $sc->{$_} ? "$_ " . ($_ eq 'mail' ? 'mail/' : '') . "$sc->{$_}\n" : () } qw(mail sig);
    $out->flush;
    my $pid = fork;
    if (!$pid) { serve($ln, $sc, $out); POSIX::_exit(0) }
    close $ln;
    my @args = ("-home=$home", '-rs=127.0.0.1');
    my $prog = $sc->{op} eq 'register' ? 'razor-admin' : "razor-$sc->{op}";
    if   ($sc->{op} eq 'register') { push @args, '-register', "-user=$user->[1]", "-pass=$user->[3]" }
    elsif ($sc->{sig}) {
        my ($e, $sig, $ep4) = split / /, $sc->{sig};
        push @args, "-sig=$sig", "-e=$e", $ep4 ? "-ep4=$ep4" : ();
    }
    else                           { push @args, '-f', "mail/$sc->{mail}" }
    my $rc = system($^X, (map { "-I$_" } @inc), "$src/bin/$prog", @args);
    waitpid $pid, 0;
    die "$sc->{name}: server failed\n" if $?;
    die "$sc->{name}: $prog did not run to its end\n" if $rc & 255;
    open $out, '>>', $path or die $!;
    print {$out} 'exit ', $rc >> 8, "\n";
    close $out;
    print "$sc->{name}: exit ", $rc >> 8, "\n";
}
