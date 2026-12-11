// SPDX-License-Identifier: BSD-2-Clause
/*
 * First process of the test system: starts tee-supplicant, runs each line of
 * /commands and powers off. Also serves as /bin/sh for xtest's system() calls.
 */
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_ARGS	32

static void exec_line(char *line)
{
	char *argv[MAX_ARGS + 1] = { NULL };
	char *p = strtok(line, " \n");
	int n = 0;

	for (; p && n < MAX_ARGS; p = strtok(NULL, " \n"))
		argv[n++] = p;
	if (n)
		execv(argv[0], argv);
	fprintf(stderr, "cannot run %s: %s\n", n ? argv[0] : "", strerror(errno));
	_exit(127);
}

static pid_t spawn(char *line)
{
	pid_t pid = fork();

	if (!pid)
		exec_line(line);
	return pid;
}

static void loopback_up(void)
{
	struct ifreq ifr = { .ifr_name = "lo", .ifr_flags = IFF_UP };
	int s = socket(AF_INET, SOCK_DGRAM, 0);

	if (s < 0 || ioctl(s, SIOCSIFFLAGS, &ifr))
		perror("lo");
	close(s);
}

int main(int argc, char *argv[])
{
	char supplicant[] = "/bin/tee-supplicant";
	char line[256];
	int status = 0;
	pid_t pid, p;
	FILE *f;
	int fd;

	/* sh -c [--] <command> */
	if (getpid() != 1)
		exec_line(argv[argc - 1]);

	mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
	mount("proc", "/proc", "proc", 0, NULL);
	mount("sysfs", "/sys", "sysfs", 0, NULL);

	fd = open("/dev/console", O_RDWR);
	dup2(fd, STDIN_FILENO);
	dup2(fd, STDOUT_FILENO);
	dup2(fd, STDERR_FILENO);
	setvbuf(stdout, NULL, _IOLBF, 0);

	loopback_up();
	spawn(supplicant);

	f = fopen("/commands", "r");
	while (f && fgets(line, sizeof(line), f)) {
		printf("RUN %s", line);
		pid = spawn(line);
		do
			p = wait(&status);
		while (p != pid && p > 0);
	}
	printf("TESTS DONE\n");
	reboot(RB_POWER_OFF);

	return 0;
}
