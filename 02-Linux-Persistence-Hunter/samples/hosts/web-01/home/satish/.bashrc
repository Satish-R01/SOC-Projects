# ~/.bashrc: executed by bash for non-login shells.
case $- in
    *i*) ;;
      *) return;;
esac
HISTCONTROL=ignoreboth
shopt -s histappend
HISTSIZE=1000
HISTFILESIZE=2000
shopt -s checkwinsize
PS1='\u@\h:\w\$ '
alias ll='ls -alF'
alias la='ls -A'
alias grep='grep --color=auto'
