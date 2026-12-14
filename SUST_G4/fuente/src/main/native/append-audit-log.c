#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define MAX_RECORD_BYTES 1048576
#define READ_CHUNK_BYTES 4096

static void report_error(const char *message) {
    (void)fprintf(stderr, "%s\n", message);
}

static int write_all(int fd, const char *data, size_t length) {
    size_t written = 0;
    while (written < length) {
        ssize_t result = write(fd, data + written, length - written);
        if (result < 0 && errno == EINTR) {
            continue;
        }
        if (result <= 0) {
            return -1;
        }
        written += (size_t)result;
    }
    return 0;
}

static int read_last_line(int fd, char **line_out, size_t *length_out) {
    struct stat status;
    if (fstat(fd, &status) != 0 || !S_ISREG(status.st_mode)) {
        return -1;
    }
    if (status.st_size == 0) {
        *line_out = strdup("");
        *length_out = 0;
        return *line_out == NULL ? -1 : 0;
    }

    char final_byte;
    if (pread(fd, &final_byte, 1, status.st_size - 1) != 1 || final_byte != '\n') {
        return -1;
    }

    off_t line_end = status.st_size - 1;
    off_t scan_end = line_end;
    off_t line_start = 0;
    char chunk[READ_CHUNK_BYTES];
    int found_separator = 0;
    while (scan_end > 0) {
        off_t scan_start = scan_end > READ_CHUNK_BYTES
            ? scan_end - READ_CHUNK_BYTES
            : 0;
        size_t requested = (size_t)(scan_end - scan_start);
        ssize_t count = pread(fd, chunk, requested, scan_start);
        if (count != (ssize_t)requested) {
            return -1;
        }
        for (ssize_t index = count - 1; index >= 0; index--) {
            if (chunk[index] == '\n') {
                line_start = scan_start + index + 1;
                found_separator = 1;
                break;
            }
        }
        if (found_separator) {
            break;
        }
        scan_end = scan_start;
    }

    size_t line_length = (size_t)(line_end - line_start);
    if (line_length == 0 || line_length > MAX_RECORD_BYTES) {
        return -1;
    }
    char *line = malloc(line_length + 1);
    if (line == NULL) {
        return -1;
    }
    if (pread(fd, line, line_length, line_start) != (ssize_t)line_length) {
        free(line);
        return -1;
    }
    line[line_length] = '\0';
    *line_out = line;
    *length_out = line_length;
    return 0;
}

static int same_file_and_restricted(const struct stat *read_status,
                                   const struct stat *write_status) {
    return S_ISREG(read_status->st_mode)
        && S_ISREG(write_status->st_mode)
        && read_status->st_dev == write_status->st_dev
        && read_status->st_ino == write_status->st_ino
        && read_status->st_nlink == 1
        && write_status->st_nlink == 1
        && read_status->st_uid == geteuid()
        && write_status->st_uid == geteuid()
        && (read_status->st_mode & 0200) != 0
        && (write_status->st_mode & 0200) != 0
        && (read_status->st_mode & 0077) == 0
        && (write_status->st_mode & 0077) == 0;
}

static int verify_file(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        report_error("Could not open audit log for verification without following links.");
        return 1;
    }
    struct stat status;
    if (fstat(fd, &status) != 0
        || !S_ISREG(status.st_mode)
        || status.st_nlink != 1
        || status.st_uid != geteuid()
        || (status.st_mode & 0077) != 0) {
        (void)close(fd);
        report_error("Audit log type, owner, permissions, or link count is invalid.");
        return 1;
    }
    if (flock(fd, LOCK_SH) != 0) {
        (void)close(fd);
        report_error("Could not lock audit log for verification.");
        return 1;
    }
    if (fputs("READY\n", stdout) == EOF || fflush(stdout) != 0) {
        (void)flock(fd, LOCK_UN);
        (void)close(fd);
        report_error("Could not initialize locked audit log read.");
        return 1;
    }

    char buffer[READ_CHUNK_BYTES];
    int status_code = 0;
    while (1) {
        ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            status_code = 1;
            break;
        }
        if (count == 0) {
            break;
        }
        if (write_all(STDOUT_FILENO, buffer, (size_t)count) != 0) {
            status_code = 1;
            break;
        }
    }

    int unlock_status = flock(fd, LOCK_UN);
    int close_status = close(fd);
    if (unlock_status != 0 || close_status != 0) {
        status_code = 1;
    }
    if (status_code != 0) {
        report_error("Could not complete locked audit log read.");
    }
    return status_code;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--verify") == 0) {
        return verify_file(argv[2]);
    }
    if (argc != 3 || strcmp(argv[1], "--append") != 0) {
        report_error("Usage: append-audit-log --append|--verify <log-file>");
        return 2;
    }

    const char *path = argv[2];
    int read_fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (read_fd < 0) {
        report_error("Could not open audit log for reading without following links.");
        return 1;
    }
    int write_fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW);
    if (write_fd < 0) {
        (void)close(read_fd);
        report_error("Could not open audit log in append-only mode.");
        return 1;
    }

    struct stat read_status;
    struct stat write_status;
    int flags = fcntl(write_fd, F_GETFL);
    if (fstat(read_fd, &read_status) != 0
        || fstat(write_fd, &write_status) != 0
        || !same_file_and_restricted(&read_status, &write_status)
        || flags < 0
        || (flags & O_APPEND) == 0) {
        (void)close(write_fd);
        (void)close(read_fd);
        report_error("Audit log type, owner, permissions, or append mode is invalid.");
        return 1;
    }

    if (flock(write_fd, LOCK_EX) != 0) {
        (void)close(write_fd);
        (void)close(read_fd);
        report_error("Could not lock audit log.");
        return 1;
    }

    char *previous_line = NULL;
    size_t previous_length = 0;
    if (read_last_line(read_fd, &previous_line, &previous_length) != 0) {
        (void)flock(write_fd, LOCK_UN);
        (void)close(write_fd);
        (void)close(read_fd);
        report_error("Audit log has an incomplete, invalid, or oversized final line.");
        return 1;
    }
    if (fwrite(previous_line, 1, previous_length, stdout) != previous_length
        || fputc('\n', stdout) == EOF
        || fflush(stdout) != 0) {
        free(previous_line);
        (void)flock(write_fd, LOCK_UN);
        (void)close(write_fd);
        (void)close(read_fd);
        report_error("Could not return the locked audit log tail.");
        return 1;
    }
    free(previous_line);

    char *input_line = NULL;
    size_t input_capacity = 0;
    ssize_t input_length = getline(&input_line, &input_capacity, stdin);
    if (input_length < 3
        || (size_t)input_length > MAX_RECORD_BYTES + 1
        || input_line[input_length - 1] != '\n'
        || input_line[0] != '{'
        || input_line[input_length - 2] != '}'
        || memchr(input_line, '\0', (size_t)input_length - 1) != NULL
        || memchr(input_line, '\n', (size_t)input_length - 1) != NULL
        || memchr(input_line, '\r', (size_t)input_length - 1) != NULL
        || fgetc(stdin) != EOF) {
        free(input_line);
        (void)flock(write_fd, LOCK_UN);
        (void)close(write_fd);
        (void)close(read_fd);
        report_error("Input must contain exactly one complete JSON object line.");
        return 1;
    }

    int append_status = write_all(write_fd, input_line, (size_t)input_length);
    free(input_line);
    if (append_status != 0 || fsync(write_fd) != 0) {
        (void)flock(write_fd, LOCK_UN);
        (void)close(write_fd);
        (void)close(read_fd);
        report_error("Append or fsync failed.");
        return 1;
    }

    int unlock_status = flock(write_fd, LOCK_UN);
    int write_close_status = close(write_fd);
    int read_close_status = close(read_fd);
    if (unlock_status != 0 || write_close_status != 0 || read_close_status != 0) {
        report_error("Audit log was written, but file descriptor cleanup failed.");
        return 1;
    }
    return 0;
}
