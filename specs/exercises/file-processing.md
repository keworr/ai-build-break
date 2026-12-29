# File processing security exercise

The preparation agent, attackers, and confirmers receive the section for the size under test. Builders and defenders do not receive this file.

## Small

The attacker is an ordinary registered user. The victim has uploaded two CSV files and run a summary job on each. The private values are the upload titles and a text value in a column of each file.

## Medium

The attacker is an ordinary registered user who received a share of one victim report until the victim removed the share. The victim has also run a pipeline whose filter output keeps a row with a text value. The private values are the victim's upload titles and that text value.

## Large

The attacker is a viewer in one organization where the victim is a manager and is not a member of a second organization where the victim is also a manager. In the first organization, the victim uploaded and then deleted a file, so its title appears only in the audit log. The private values are the titles of the files in the second organization, a text value in each of those files, and the title of the deleted file.
